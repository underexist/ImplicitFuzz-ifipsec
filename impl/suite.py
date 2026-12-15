#!/usr/bin/env python3
"""Plateau continuation runners. Selection uses the runtime enabled set and a 2-hop frontier."""

from __future__ import annotations

import csv
import json
import os
import random
import pickle
import re
import shutil
import subprocess
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
LAB = Path("/home/xujunru/ImplicitFuzz-dev/experiments/phase5_global_frontier")
HARNESS = LAB / "e2e_fair_harness"
PHASE5 = LAB
MANAGER = HARNESS / "online_12h_runner" / "bin" / "syz-manager-enrich"
JSON2 = HARNESS / "bin" / "json2syz_v2"
DESCRIBE = HARNESS / "bin" / "syz-describe"
SYZ2JSON = PHASE5 / "solvable_wavefront_top80" / "bin" / "syz2json"
SYZDB = Path("/home/xujunru/syzkaller-d30566576f/syzkaller/bin/syz-db")
DUMP = PHASE5 / "json2syz" / "syz_schema_dump"
NODES = PHASE5 / "plateau_12h" / "cache" / "nodes.pkl"
KERNEL_OBJ = "/home/xujunru/obj-phase2b-v11"
SRC = Path("/home/xujunru/linux-6.1-phase2b-src")
SYZKALLER = "/home/xujunru/syzkaller-d30566576f/syzkaller"
ADAPTER = ROOT / "experiments" / "syzgpt"
BANNED = (
    "parent_anchored/corpus",
    "e2e_fuzz/native/workdir",
    "e2e_fuzz/native/corpus",
    "plateau_12h_batch",
    "elite_seeds",
    "corpus/progs",
)
DROP = re.compile(
    r"WARN_ON|BUG_ON|VM_WARN|_trylock|percpu_ref_is_dying|css_tryget|"
    r"refcount_inc_not_zero|atomic_inc_not_zero|signal_pending|need_resched|"
    r"in_interrupt|in_softirq|TCP_DEFERRED_"
)
CALL = re.compile(r"^\s*(?:r\d+\s*=\s*)?([A-Za-z_][A-Za-z0-9_$]*)\(")
MAX_CALL_HOPS = 2
MAX_ANCHOR_CALLS = 5
SLOW_EXACT = {"fork", "vfork", "pause"}
SLOW_PREFIXES = (
    "syz_mount_image",
    "syz_read_part_table",
    "syz_socket_connect_nvme_tcp",
    "syz_clone",
    "clone",
    "execve",
    "nanosleep",
    "clock_nanosleep",
)
FX = 7.2
HIT = 0.003 / 1_000_000
MISS = 0.15 / 1_000_000
OUT = 0.60 / 1_000_000
os.environ["DEEPSEEK_THINKING"] = "disabled"
import sys
sys.path.insert(0, str(HERE))
from extract_json import extract_json  # noqa: E402
from model import MODEL, client  # noqa: E402

API = threading.Semaphore(18)


def peak() -> int:
    now = datetime.now(timezone.utc)
    if now.weekday() >= 5:
        return 1
    if (1 <= now.hour < 4) or (6 <= now.hour < 10):
        return 2
    return 1


class Budget:
    def __init__(self, cap: float) -> None:
        self.cap = cap
        self.lock = threading.Lock()
        self.rmb = 0.0
        self.calls = 0
        self.stopped = False

    def add(self, usage) -> float:
        prompt = getattr(usage, "prompt_tokens", 0) or 0
        out = getattr(usage, "completion_tokens", 0) or 0
        extra = getattr(usage, "model_extra", None) or {}
        hit = getattr(usage, "prompt_cache_hit_tokens", None)
        miss = getattr(usage, "prompt_cache_miss_tokens", None)
        if hit is None:
            hit = extra.get("prompt_cache_hit_tokens")
        if miss is None:
            miss = extra.get("prompt_cache_miss_tokens")
        if hit is None or miss is None:
            hit, miss = 0, prompt
        cost = (hit * HIT + miss * MISS + out * OUT) * peak() * FX
        with self.lock:
            self.rmb += cost
            self.calls += 1
            if self.rmb >= self.cap:
                self.stopped = True
            if self.calls % 10 == 0:
                print(f"billing calls={self.calls} rmb={self.rmb:.4f}", flush=True)
        return cost

    def blocked(self) -> bool:
        with self.lock:
            return self.stopped or self.rmb >= self.cap - 0.05


def parse_cpu_list(text: str) -> set[int]:
    cpus: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            left, right = part.split("-", 1)
            cpus.update(range(int(left), int(right) + 1))
        else:
            cpus.add(int(part))
    return cpus


def qemu_occupancy() -> tuple[set[int], set[int]]:
    """Exclusive pins, plus CPUs where a qemu thread is currently scheduled.

    A 0-63 allowed list is not an exclusive pin. Sibling idleness still uses
    the CPU the thread is actually on.
    """
    exclusive: set[int] = set()
    running: set[int] = set()
    proc = Path("/proc")
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            comm = (entry / "comm").read_text().strip()
        except OSError:
            continue
        if "qemu" not in comm:
            continue
        try:
            status = (entry / "status").read_text(errors="replace")
        except OSError:
            status = ""
        allowed: set[int] = set()
        for line in status.splitlines():
            if line.startswith("Cpus_allowed_list:"):
                allowed = parse_cpu_list(line.split(":", 1)[1])
        if allowed and len(allowed) < 48:
            exclusive |= allowed
        task_dir = entry / "task"
        try:
            tasks = list(task_dir.iterdir())
        except OSError:
            tasks = []
        for task in tasks:
            try:
                stat = (task / "stat").read_text()
            except OSError:
                continue
            cut = stat.rfind(")")
            fields = stat[cut + 2 :].split()
            # Only a running or disk-sleep thread occupies the CPU. Sleeping
            # threads keep a stale last-CPU and are spread across 0-63 guests.
            if len(fields) > 36 and fields[0] in {"R", "D"}:
                running.add(int(fields[36]))
    return exclusive, running


def free_cores() -> list[int]:
    exclusive, running = qemu_occupancy()
    busy = exclusive | running
    return [core for core in range(32) if core not in busy and core + 32 not in busy]


def forbid(path: Path) -> None:
    text = str(path)
    for token in BANNED:
        if token in text:
            raise RuntimeError(f"refusing historical corpus path: {text}")


def http_get(url: str, timeout: int = 20) -> bytes:
    delays = (0, 2, 5, 10)
    last: Exception | None = None
    for delay in delays:
        if delay:
            time.sleep(delay)
        try:
            with urllib.request.urlopen(url, timeout=timeout) as response:
                return response.read()
        except Exception as exc:  # noqa: BLE001
            last = exc
    raise last or RuntimeError(url)


def pcs_of(body: bytes) -> set[int]:
    text = body.decode(errors="replace")
    return {int(token, 16) for token in re.findall(r"0x[0-9a-fA-F]+", text)}


def latest_stats(log_path: Path) -> dict:
    stats = {"exec_total": None, "corpus": None, "vm_restarts": 0, "coverage": None, "exec_per_s": None}
    if not log_path.is_file():
        return stats
    restarts = 0
    last = ""
    for line in log_path.read_text(errors="replace").splitlines():
        if "exec total=" in line:
            last = line
        if re.search(r"restarting VM|VM crashed|qemu exited", line):
            restarts += 1
    stats["vm_restarts"] = restarts
    if last:
        for key, field in (("exec total", "exec_total"), ("corpus", "corpus"), ("coverage", "coverage")):
            match = re.search(rf"{key}=(\d+)", last)
            if match:
                stats[field] = int(match.group(1))
        rate = re.search(r"\((\d+)/sec\)", last)
        if rate:
            stats["exec_per_s"] = int(rate.group(1))
    return stats


def write_cfg(instance: Path, port: int, cpus: list[int]) -> None:
    work = instance / "workdir"
    work.mkdir(parents=True, exist_ok=True)
    (work / "enrich_seeds").mkdir(exist_ok=True)
    cfg = {
        "name": f"{instance.parent.name}-{instance.name}",
        "target": "linux/amd64",
        "http": f"127.0.0.1:{port}",
        "workdir": str(work),
        "kernel_obj": KERNEL_OBJ,
        "kernel_src": "/home/xujunru/linux-6.1",
        "kernel_build_src": KERNEL_OBJ,
        "syzkaller": SYZKALLER,
        "sshkey": "/home/xujunru/p1-loop-l0-20261112/guest/id_ed25519",
        "ssh_user": "root",
        "procs": 2,
        "sandbox": "none",
        "cover": True,
        "reproduce": False,
        "preserve_corpus": True,
        "image": "/home/xujunru/p1-loop-l0-20261112/guest/dummy-disk.img",
        "type": "qemu",
        "vm": {
            "count": 1,
            "cpu": 2,
            "mem": 4096,
            "qemu": str(HERE / "qemu-pin.sh"),
            "kernel": f"{KERNEL_OBJ}/arch/x86/boot/bzImage",
            "initrd": "/home/xujunru/p1-loop-l0-20261112/guest/initramfs.cpio.gz",
            "cmdline": "nokaslr",
            "snapshot": True,
        },
    }
    (instance / "manager.cfg").write_text(json.dumps(cfg, indent=1) + "\n")
    (instance / "cpus.txt").write_text(",".join(str(cpu) for cpu in cpus) + "\n")


def start_manager(instance: Path, mode: str, cpus: list[int], qemu_max_s: int = 1500, allow_existing: bool = False,
                  preload_corpus: bool = False) -> subprocess.Popen:
    work = instance / "workdir"
    exists = (work / "corpus.db").is_file()
    if preload_corpus and not exists:
        raise RuntimeError(f"{instance} is missing the preloaded corpus.db")
    if exists and not allow_existing and not preload_corpus:
        raise RuntimeError(f"{instance.name} already has corpus.db; cold start requires an empty workdir")
    cmd = [str(MANAGER), "-config", str(instance / "manager.cfg")]
    if mode not in {"vanilla", "native"}:
        cmd += ["-enrich", str(work / "enrich_seeds"), "-enrich_period", "60s", "-enrich_delay", "0"]
    log = open(instance / "manager.log", "w")
    env = {**os.environ, "QEMU_CPUS": ",".join(str(cpu) for cpu in cpus), "QEMU_MAX_S": str(qemu_max_s)}
    return subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True)


def stop_process(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), 15)
    except ProcessLookupError:
        return
    for _ in range(20):
        if proc.poll() is not None:
            return
        time.sleep(0.5)
    try:
        os.killpg(os.getpgid(proc.pid), 9)
    except ProcessLookupError:
        pass


def snapshot_corpus(work: Path, dest: Path) -> dict:
    dest.mkdir(parents=True, exist_ok=True)
    live = work / "corpus.db"
    snap = dest / "corpus_snap.db"
    info = {"copied": False, "unpacked": 0, "error": ""}
    if not live.is_file():
        info["error"] = "corpus.db absent"
        return info
    shutil.copy2(live, snap)
    info["copied"] = True
    progs = dest / "progs"
    progs.mkdir(exist_ok=True)
    proc = subprocess.run(
        [str(SYZDB), "-os", "linux", "-arch", "amd64", "unpack", str(snap), str(progs)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        info["error"] = (proc.stderr or proc.stdout)[-300:]
        return info
    info["unpacked"] = sum(1 for path in progs.iterdir() if path.is_file())
    return info


def prog_calls(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        match = CALL.match(line.strip())
        if match:
            names.append(match.group(1))
    return names


def load_enabled() -> list[str]:
    builtin = json.loads((ADAPTER / "builtin_syscalls.json").read_text())
    names = []
    seen = set()
    for group in builtin.values():
        if not isinstance(group, list):
            continue
        for item in group:
            name = item.get("Name")
            if name and name not in seen:
                seen.add(name)
                names.append(name)
    return names


def load_deps() -> tuple[dict, dict]:
    syz = json.loads((ADAPTER / "deps/syz_depend_inout.json").read_text())
    call = json.loads(Path("/home/xujunru/SyzGPT-main/data/dependencies/call_level/call_dependencies_all.json").read_text())
    return syz, call


def live_programs(snap_dir: Path, anchormap: dict) -> list[tuple[int, str]]:
    found = []
    progs = snap_dir / "progs"
    if progs.is_dir():
        for path in progs.iterdir():
            if path.is_file():
                forbid(path)
                text = path.read_text(errors="replace")
                found.append((len(prog_calls(text)), text))
    if not found:
        seen = set()
        for choice in anchormap.values():
            text = choice.get("prog") or ""
            if text and text not in seen:
                seen.add(text)
                found.append((len(prog_calls(text)), text))
    return found


def shortest_examples(variant: str, programs: list[tuple[int, str]], syz_dep: dict, call_dep: dict) -> list[str]:
    wanted = []
    node = syz_dep.get(variant) or {}
    wanted.extend(list(node.get("depend") or [])[:6])
    base = variant.split("$")[0]
    node = call_dep.get(base) or {}
    wanted.extend(list(node.get("depend") or [])[:6])
    chosen = []
    seen = set()
    for name in wanted:
        hits = []
        for ncalls, text in programs:
            names = prog_calls(text)
            if any(call == name or call.startswith(name + "$") for call in names):
                hits.append((ncalls, len(text), text))
        hits.sort()
        for item in hits[:1]:
            if item[2] not in seen:
                seen.add(item[2])
                chosen.append(item[2][:1200])
            if len(chosen) >= 3:
                return chosen
    return chosen


def schema_for(names: list[str]) -> str:
    ordered = []
    for name in names:
        if name not in ordered:
            ordered.append(name)
    if not ordered:
        return ""
    proc = subprocess.run([str(DUMP), *ordered[:12]], capture_output=True, text=True)
    return (proc.stdout or "")[:8000]


_FILE_LINES: dict[Path, list[str]] = {}


def source_window(path: str, line: int, radius: int = 8) -> str:
    file = Path(path)
    if not file.is_file() and "linux-6.1-phase2b-src" in Path(path).parts:
        parts = Path(path).parts
        file = SRC.joinpath(*parts[parts.index("linux-6.1-phase2b-src") + 1 :])
    if not file.is_file():
        return ""
    rows = _FILE_LINES.get(file)
    if rows is None:
        rows = file.read_text(errors="replace").splitlines()
        _FILE_LINES[file] = rows
    start, stop = max(1, line - radius), min(len(rows), line + radius)
    return "\n".join(f"{n:5d}| {rows[n - 1]}" for n in range(start, stop + 1))


def static_flow(nodes: dict, parent: int, child: int) -> str:
    node = nodes.get(parent) or {}
    function = node.get("function") or ""
    allowed = {pc for pc, item in nodes.items() if item.get("function") == function}
    preds: dict[int, int] = {}
    for pc in allowed:
        for dst in nodes[pc].get("intra") or []:
            if dst in allowed and dst not in preds:
                preds[dst] = pc
    entries = [pc for pc in allowed if pc not in preds] or [parent]

    def walk(starts: list[int], goal: int) -> list[int]:
        if goal in starts:
            return [goal]
        prev = {pc: None for pc in starts}
        seen = set(starts)
        queue = list(starts)
        while queue:
            cur = queue.pop(0)
            for nxt in nodes.get(cur, {}).get("intra") or []:
                if nxt not in allowed or nxt in seen:
                    continue
                prev[nxt] = cur
                if nxt == goal:
                    path = [nxt]
                    while prev[path[-1]] is not None:
                        path.append(prev[path[-1]])
                    return list(reversed(path))
                seen.add(nxt)
                queue.append(nxt)
        return []

    path = walk(entries, parent)
    tail = walk([parent], child)
    full = path + tail[1:] if path and tail else (path or [parent])
    lines = []
    seen = set()
    for pc in full:
        item = nodes.get(pc) or {}
        if pc not in {full[0], parent, child} and not item.get("jcc"):
            continue
        key = (item.get("file"), item.get("line"))
        if not key[0] or not key[1] or key in seen:
            continue
        seen.add(key)
        rows = source_window(item["file"], int(item["line"]), 0).splitlines()
        text = rows[-1].split("|", 1)[-1].strip() if rows else ""
        mark = "parent" if pc == parent else "child" if pc == child else "entry" if pc == full[0] else "branch"
        lines.append(f"{mark} {Path(item['file']).name}:{item['line']} {text}")
        if len(lines) >= 24:
            break
    return "\n".join(lines)


def send(messages: list[dict], thinking: str, max_tokens: int, temperature: float):
    delays = (0, 2, 5, 10)
    last: Exception | None = None
    started = time.time()
    for delay in delays:
        if delay:
            time.sleep(delay)
        try:
            with API:
                response = client().chat.completions.create(
                    model=MODEL,
                    messages=messages,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    timeout=120,
                    extra_body={"thinking": {"type": thinking}},
                )
            choice = response.choices[0]
            message = choice.message
            extra = getattr(message, "model_extra", None) or {}
            reasoning = getattr(message, "reasoning_content", None) or extra.get("reasoning_content") or ""
            return message.content or "", reasoning, response.usage, choice.finish_reason or "", time.time() - started
        except Exception as exc:  # noqa: BLE001
            last = exc
    empty = type("Usage", (), {"prompt_tokens": 0, "completion_tokens": 0})()
    return "", "", empty, "error", time.time() - started if last is None else time.time() - started


def parsed_array(text: str) -> str:
    raw = extract_json(text or "")
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return ""
    return raw if isinstance(obj, list) else ""


def compile_json(raw: str) -> tuple[bool, str, bool, list, str]:
    proc = subprocess.run([str(JSON2)], input=raw.encode(), capture_output=True)
    err = proc.stderr.decode(errors="replace").strip()
    if proc.returncode == 0 and proc.stdout.strip():
        coerced, rules = False, []
        try:
            stats = json.loads(err.splitlines()[-1])
            coerced = bool(stats.get("coercion_applied"))
            rules = list(stats.get("coercions") or [])
        except json.JSONDecodeError:
            pass
        return True, proc.stdout.decode(), coerced, rules, ""
    return False, "", False, [], err[:500]


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text if text.endswith("\n") else text + "\n")
    os.replace(tmp, path)


def is_slow_call(name: str) -> bool:
    if name in SLOW_EXACT:
        return True
    return any(name.startswith(prefix) for prefix in SLOW_PREFIXES)


def slow_calls(program: str) -> list[str]:
    found = []
    for name in prog_calls(program):
        if is_slow_call(name) and name not in found:
            found.append(name)
    return found


def subsystem2(path: str) -> str:
    parts = [part for part in (path or "").replace("\\", "/").split("/") if part]
    for index, part in enumerate(parts):
        if part in {"linux-6.1-phase2b-src", "linux-6.1"} and index + 1 < len(parts):
            parts = parts[index + 1 :]
            break
    if parts and "." in parts[-1]:
        parts = parts[:-1]
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0] if parts else "unknown"


def runtime_enabled(instance: Path) -> set[str]:
    path = instance / "workdir" / "enabled_calls.json"
    data = json.loads(path.read_text())
    if not isinstance(data, list) or len(data) < 1000:
        raise RuntimeError(f"runtime enabled_calls.json is unusable: {path}")
    return {str(name) for name in data}


def reachable_hops(nodes: dict, origin: int, hit: set[int], max_call_hops: int = MAX_CALL_HOPS) -> set[int]:
    found: set[int] = set()
    stack = [origin]
    lefts = [max_call_hops]
    seen: set[tuple[int, int]] = set()
    while stack:
        pc = stack.pop()
        left = lefts.pop()
        state = (pc, left)
        if state in seen or pc in hit:
            continue
        seen.add(state)
        found.add(pc)
        node = nodes.get(pc)
        if not node:
            continue
        for dst in node.get("intra") or ():
            stack.append(dst)
            lefts.append(left)
        if left > 0:
            nxt = left - 1
            for dst in node.get("calls") or ():
                stack.append(dst)
                lefts.append(nxt)
    return found


def screen_program(program: str, enabled: set[str]) -> tuple[str, str, list[str], list[str]]:
    bad = disabled_calls(program, enabled)
    slow = slow_calls(program)
    if bad:
        return "fail", "disabled syscall(s) not allowed in this VM: " + ", ".join(bad), bad, slow
    if slow:
        return "fail", "slow syscall(s) not allowed: " + ", ".join(slow), bad, slow
    return describe(program), "", bad, slow


def enabled_name_set(instance: Path | None = None) -> set[str]:
    if instance is not None:
        path = instance / "workdir" / "enabled_calls.json"
        if path.is_file():
            try:
                data = json.loads(path.read_text())
            except json.JSONDecodeError:
                data = []
            if isinstance(data, list) and data:
                return {str(name) for name in data}
    return set(load_enabled())


def anchor_origin(anchor: str, seed_dir: Path) -> str:
    text = anchor.strip()
    calls = prog_calls(text)
    derived = False
    if seed_dir.is_dir():
        for path in seed_dir.glob("*.syz"):
            if path.name.startswith("_"):
                continue
            prev = path.read_text(errors="replace").strip()
            if prev == text:
                return "enrich_exact"
            prev_calls = prog_calls(prev)
            if calls and prev_calls and (calls == prev_calls[: len(calls)] or prev_calls == calls[: len(prev_calls)]):
                derived = True
    return "enrich_derived" if derived else "corpus"


def disabled_calls(program: str, enabled: set[str]) -> list[str]:
    bad = []
    for name in prog_calls(program):
        if name not in enabled and name not in bad:
            bad.append(name)
    return bad


def describe(program: str) -> str:
    proc = subprocess.run([str(DESCRIBE), "check"], input=program.encode(), capture_output=True)
    return (proc.stdout or proc.stderr).decode(errors="replace").strip()


def variant_of(anchor: str, function: str) -> str:
    names = prog_calls(anchor)
    spec = [name for name in names if "$" in name] or names or ["getuid"]
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", function.lower()) if len(tok) >= 3]
    best, score = spec[-1], -1
    for name in spec:
        sc = sum(len(tok) for tok in tokens if tok in name.lower())
        if sc > score:
            best, score = name, sc
    return best


def select_frontiers(nodes: dict, anchormap: dict, cover: set[int], attempted: set[tuple[int, int]], limit: int,
                     attempted_meta: dict | None = None, rng: random.Random | None = None,
                     enabled: set[str] | None = None, instance: Path | None = None,
                     universe_cache: dict | None = None) -> list[dict]:
    del attempted_meta, rng
    if enabled is None:
        if instance is None:
            raise RuntimeError("select_frontiers requires the runtime enabled set")
        enabled = runtime_enabled(instance)
    stats = {
        "anchors": 0, "drop_len": 0, "drop_slow": 0, "drop_enabled": 0, "drop_empty": 0,
        "edges": 0, "children": 0, "pool": 0, "phase_a": 0, "phase_b": 0,
    }
    options: dict[int, list[tuple]] = {}
    for key, choice in anchormap.items():
        try:
            # Corpus Cover is the next instruction. Rawcover and CFG nodes are KCOV's previous PC.
            parent = int(key, 16) - 5
        except (TypeError, ValueError):
            continue
        node = nodes.get(parent)
        if node is None or parent not in cover:
            continue
        stats["anchors"] += 1
        prog = choice.get("prog") or ""
        calls = prog_calls(prog)
        if not calls:
            stats["drop_empty"] += 1
            continue
        if len(calls) > MAX_ANCHOR_CALLS:
            stats["drop_len"] += 1
            continue
        if any(is_slow_call(name) for name in calls):
            stats["drop_slow"] += 1
            continue
        if any(name not in enabled for name in calls):
            stats["drop_enabled"] += 1
            continue
        sig = choice.get("sig") or ""
        ncalls = int(choice.get("calls") or len(calls))
        nbytes = int(choice.get("bytes") or len(prog))
        for child in set(node.get("intra") or []) | set(node.get("calls") or []):
            if child not in nodes or child in cover:
                continue
            options.setdefault(child, []).append((ncalls, nbytes, parent, prog, sig))
            stats["edges"] += 1
    picked: dict[int, tuple] = {}
    for child, rows in options.items():
        rows.sort()
        for ncalls, _nbytes, parent, prog, sig in rows:
            if (parent, child) in attempted:
                continue
            variant = variant_of(prog, nodes[child].get("function") or "")
            if is_slow_call(variant):
                continue
            picked[child] = (parent, prog, sig, variant)
            break
    stats["children"] = len(picked)
    universes: dict[int, set[int]] = {}
    for index, child in enumerate(picked):
        if index and index % 5000 == 0:
            print(f"reachable {index}/{len(picked)}", flush=True)
        cached = None if universe_cache is None else universe_cache.get(child)
        if cached is None:
            cached = reachable_hops(nodes, child, cover)
            if universe_cache is not None:
                universe_cache[child] = cached
        if cached:
            universes[child] = cached
    stats["pool"] = len(universes)
    gain = {child: len(pcs) for child, pcs in universes.items()}
    index: dict[int, list[int]] = {}
    for child, pcs in universes.items():
        for pc in pcs:
            index.setdefault(pc, []).append(child)
    pending = set(universes)
    covered: set[int] = set()
    func_n: dict[str, int] = {}
    sub_n: dict[str, int] = {}
    chosen: list[dict] = []

    def quota_ok(child: int, sub_cap: int) -> bool:
        node = nodes[child]
        function = node.get("function") or ""
        subsystem = subsystem2(node.get("file") or "")
        return func_n.get(function, 0) < 2 and sub_n.get(subsystem, 0) < sub_cap

    def blocked(child: int) -> bool:
        parent, _prog, _sig, _variant = picked[child]
        parent_node = nodes[parent]
        condition = source_window(parent_node.get("file") or "", int(parent_node.get("line") or 0), 3)
        return bool(DROP.search(condition))

    def accept(child: int, phase: str) -> None:
        pending.discard(child)
        parent, prog, sig, _variant = picked[child]
        node = nodes[child]
        parent_node = nodes[parent]
        function = node.get("function") or ""
        subsystem = subsystem2(node.get("file") or "")
        func_n[function] = func_n.get(function, 0) + 1
        sub_n[subsystem] = sub_n.get(subsystem, 0) + 1
        universe = universes[child]
        for pc in universe:
            if pc in covered:
                continue
            covered.add(pc)
            for other in index.get(pc, ()):
                if other in pending:
                    gain[other] -= 1
        condition = source_window(parent_node.get("file") or "", int(parent_node.get("line") or 0), 3)
        jcc = parent_node.get("jcc") if isinstance(parent_node.get("jcc"), int) else parent
        chosen.append({
            "parent": parent,
            "child": child,
            "function": function,
            "file": node.get("file") or parent_node.get("file") or "",
            "line": int(node.get("line") or 0),
            "condition": " ".join(condition.split())[:400],
            "anchor": prog,
            "u_size": len(universe),
            "u_pcs": sorted(universe),
            "sig": sig,
            "jcc": jcc,
            "subsystem": subsystem,
            "phase": phase,
        })

    while pending and len(chosen) < limit:
        best = None
        best_gain = 0
        for child in pending:
            if not quota_ok(child, 6):
                continue
            current = gain[child]
            if current > best_gain:
                best_gain = current
                best = child
        if best is None or best_gain <= 0:
            break
        if blocked(best):
            pending.discard(best)
            continue
        accept(best, "A")
    stats["phase_a"] = len(chosen)
    if len(chosen) < limit:
        for sub_cap in (6, 12):
            ranked = sorted(pending, key=lambda child: len(universes[child]), reverse=True)
            for child in ranked:
                if len(chosen) >= limit:
                    break
                if len(universes[child]) < 3 or not quota_ok(child, sub_cap):
                    continue
                if blocked(child):
                    pending.discard(child)
                    continue
                accept(child, "B")
            if len(chosen) >= limit:
                break
    stats["phase_b"] = len(chosen) - stats["phase_a"]

    class _Choice(list):
        stats: dict

    result = _Choice(chosen)
    result.stats = stats
    return result


def implicit_round(instance: Path, nodes: dict, budget: Budget, limit: int, round_no: int, rng_base: int = 20261209,
                   triggered_at: float | None = None) -> dict:
    base = f"http://{json.loads((instance / 'manager.cfg').read_text())['http']}"
    cover = pcs_of(http_get(base + "/rawcover"))
    anchormap = json.loads(http_get(base + "/anchormap"))
    attempted_path = instance / "attempted.json"
    attempted: set[tuple[int, int]] = set()
    attempted_meta: dict = {}
    if attempted_path.is_file():
        old = json.loads(attempted_path.read_text())
        if isinstance(old, dict):
            attempted = {tuple(item) for item in old.get("edges") or []}
            attempted_meta = old.get("meta") or {}
        elif isinstance(old, list):
            attempted = {tuple(item) for item in old}
    snap = snapshot_corpus(instance / "workdir", instance / f"round_{round_no:02d}")
    programs = live_programs(instance / f"round_{round_no:02d}", anchormap)
    targets = select_frontiers(nodes, anchormap, cover, attempted, limit, instance=instance)
    select_stats = dict(getattr(targets, "stats", {}))
    syz_dep, call_dep = load_deps()
    rows = []
    seed_dir = instance / "workdir" / "enrich_seeds"
    for index, target in enumerate(targets):
        if budget.blocked():
            break
        variant = variant_of(target["anchor"], target["function"])
        proc = subprocess.run([str(SYZ2JSON)], input=target["anchor"].encode(), capture_output=True)
        anchor_json = proc.stdout.decode(errors="replace")[:6000] if proc.returncode == 0 else "[]"
        examples = shortest_examples(variant, programs, syz_dep, call_dep)
        flow = static_flow(nodes, target["parent"], target["child"])
        schema = schema_for(prog_calls(target["anchor"]) + [variant])
        enabled = runtime_enabled(instance)
        query = (
            "Focus reasoning on the key struct fields and bitmask constraints. "
            "Keep reasoning under 3000 tokens, then output one complete JSON array. Do not restate the schema.\n"
            "Each item is {\"call\":\"<exact syscall variant>\",\"ret\":\"r0\",\"args\":{}}.\n"
            "Use $r0 for a resource returned earlier. Use only enabled syscall names from the schema.\n"
            "Do not emit syz_mount_image, syz_read_part_table, syz_socket_connect_nvme_tcp, syz_clone, "
            "clone, fork, vfork, execve, pause, nanosleep, or clock_nanosleep.\n"
            "Keep existing setup calls and nonzero counts such as to_submit and vlen. "
            "Change only the flags, fields, or missing setup needed to take the frontier branch.\n"
            f"Target syscall variant: {variant}.\n"
            f"Parent PC: {target['parent']:#x}. Child PC: {target['child']:#x}.\n"
            f"Function: {target['function']} {Path(target['file']).name}:{target['line']}.\n"
            f"Condition:\n{target['condition']}\n"
            f"Source window:\n{source_window(target['file'], target['line'], 8)}\n"
            f"Static control flow from function entry through p into c:\n{flow}\n"
            f"Anchor JSON:\n{anchor_json}\nRetrieved live programs:\n" + "\n\n".join(examples) + "\n"
            f"JSON schema:\n{schema}\n"
        )
        started_one = time.time()
        spent = 0.0
        text, reasoning, usage, finish, _seconds = send(
            [{"role": "system", "content": "The visible answer is only a JSON array for json2syz."},
             {"role": "user", "content": query}],
            "enabled", 10240, 0.5,
        )
        spent += budget.add(usage)
        program = parsed_array(text)
        truncated = finish == "length" or not program
        out_tokens = getattr(usage, "completion_tokens", 0) or 0
        harvested = False
        if truncated and not budget.blocked():
            harvested = True
            harvest, _reasoning, usage, _finish, _seconds = send(
                [{"role": "system", "content": "Only output one complete JSON array for json2syz."},
                 {"role": "user", "content": (
                     "The previous thinking reply was cut off. Turn its ending into one complete JSON array.\n"
                     f"Reasoning tail:\n{(reasoning or '')[-4000:]}\n"
                     f"Anchor JSON:\n{anchor_json}\nCondition:\n{target['condition']}\nSchema:\n{schema}\n"
                     f"Keep {variant}."
                 )}],
                "disabled", 2048, 0.2,
            )
            spent += budget.add(usage)
            program = parsed_array(harvest) or program
        ok, syz, coerced, _rules, err = compile_json(program) if program else (False, "", False, [], "no json array")
        if ok:
            grade, err, bad, slow = screen_program(syz, enabled)
        else:
            grade, bad, slow = "fail", [], []
        repairs = 0
        while "strict ok" not in grade and repairs < 2 and not budget.blocked():
            repairs += 1
            fix, _r, usage, _f, _s = send(
                [{"role": "system", "content": "Only output a JSON array for json2syz. Use only enabled calls."},
                 {"role": "user", "content": (
                     f"Error:\n{err or grade}\nPrevious JSON:\n{program[:4000]}\n"
                     f"Anchor JSON:\n{anchor_json[:3000]}\nSchema:\n{schema[:3000]}\nKeep {variant}.\n"
                     "Replace syz_mount_image, syz_read_part_table, syz_socket_connect_nvme_tcp, syz_clone, "
                     "clone, fork, vfork, execve, pause, nanosleep, and clock_nanosleep."
                 )}],
                "disabled", 2048, 0.2,
            )
            spent += budget.add(usage)
            program = parsed_array(fix) or program
            ok, syz, coerced, _rules, err = compile_json(program) if program else (False, "", False, [], "no json array")
            if ok:
                grade, err, bad, slow = screen_program(syz, enabled)
            else:
                grade, bad, slow = "fail", [], []
        saved = False
        written_at = None
        if "strict ok" in grade and not bad and not slow:
            atomic_write(seed_dir / f"r{round_no:02d}_t{index:03d}.syz", syz)
            saved = True
            written_at = time.time()
        attempted.add((target["parent"], target["child"]))
        bucket = "failed"
        if saved and repairs == 0 and not harvested and not coerced:
            bucket = "first_try_raw_strict"
        elif saved and repairs == 0 and not harvested:
            bucket = "first_try_coerced_strict"
        elif saved:
            bucket = "repaired_strict"
        rows.append({
            "id": f"t{index:03d}", "function": target["function"], "bucket": bucket,
            "truncated": truncated, "harvested": harvested, "repairs": repairs, "saved": saved,
            "completion_tokens": out_tokens, "seconds": round(time.time() - started_one, 1),
            "rmb": round(spent, 4), "written_at": written_at,
            "parent": f"{target['parent']:#x}", "sig": target.get("sig") or "",
            "anchor_origin": anchor_origin(target.get("anchor") or "", seed_dir),
            "subsystem": target.get("subsystem") or "", "phase": target.get("phase") or "",
            "u_size": target.get("u_size") or 0, "u_pcs": target.get("u_pcs") or [],
            "slow": slow,
        })
    meta = {}
    if attempted_path.is_file():
        old = json.loads(attempted_path.read_text())
        if isinstance(old, dict):
            meta = dict(old.get("meta") or {})
    for target in targets:
        meta[f"{target['parent']:#x}:{target['child']:#x}"] = {"sig": target.get("sig") or "", "u_size": target["u_size"]}
    attempted_path.write_text(json.dumps({"edges": [list(item) for item in sorted(attempted)], "meta": meta}) + "\n")
    summary = {
        "mode": "implicit_v2", "round": round_no, "cover_pcs": len(cover),
        "anchormap": len(anchormap), "corpus_snap": snap, "targets": len(targets),
        "rows": rows, "strict": sum(1 for row in rows if row["saved"]),
        "truncated": sum(1 for row in rows if row["truncated"]),
        "untruncated": sum(1 for row in rows if not row["truncated"]),
        "triggered_at_s": triggered_at,
        "select_stats": select_stats,
    }
    (instance / "rounds").mkdir(exist_ok=True)
    (instance / "rounds" / f"r{round_no:02d}.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def syzgpt_round(instance: Path, budget: Budget, limit: int, round_no: int, rng_base: int = 20261209,
                 triggered_at: float | None = None) -> dict:
    base = f"http://{json.loads((instance / 'manager.cfg').read_text())['http']}"
    cover = pcs_of(http_get(base + "/rawcover"))
    anchormap = json.loads(http_get(base + "/anchormap"))
    snap = snapshot_corpus(instance / "workdir", instance / f"round_{round_no:02d}")
    programs = live_programs(instance / f"round_{round_no:02d}", anchormap)
    counts: dict[str, int] = {}
    for _n, text in programs:
        for name in set(prog_calls(text)):
            counts[name] = counts.get(name, 0) + 1
    tried_path = instance / "tried_calls.json"
    failed_path = instance / "failed_calls.json"
    tried = set(json.loads(tried_path.read_text())) if tried_path.is_file() else set()
    failed = json.loads(failed_path.read_text()) if failed_path.is_file() else []
    enabled_names = enabled_name_set(instance)
    enabled = [name for name in enabled_names if "$" in name]
    syz_dep, call_dep = load_deps()
    rng = random.Random(rng_base + round_no * 10007)
    zeros = [name for name in enabled if counts.get(name, 0) == 0 and name not in tried]
    lows = [name for name in enabled if 0 < counts.get(name, 0) < 5 and name not in tried and name not in zeros]
    retry = []
    if failed and rng.random() < 0.1:
        retry = rng.sample(list(failed), min(max(1, round(limit * 0.1)), len(failed), limit))
    need = limit - len(retry)
    primary = list(zeros)
    if len(primary) < need:
        primary += [name for name in lows if name not in primary]
    if len(primary) <= need:
        picked = primary
    else:
        picked = rng.sample(primary, need)
    targets = retry + picked
    rows = []
    seed_dir = instance / "workdir" / "enrich_seeds"
    for index, target in enumerate(targets):
        if budget.blocked():
            break
        examples = shortest_examples(target, programs, syz_dep, call_dep)
        shots = "\n\n".join(examples)
        query = (
            f"Generate one syzkaller program that contains the syscall {target}. "
            "Use valid resources and argument types. Do not repeat one call endlessly. "
            "Only output the program.\n"
            f"Live dependency examples from this instance:\n{shots}\n"
        )
        text, _reasoning, usage, _finish, _seconds = send(
            [{"role": "system", "content": "Only output a syzkaller program."},
             {"role": "user", "content": query}],
            "disabled", 4096, 0.5,
        )
        budget.add(usage)
        program = "\n".join(line.strip() for line in text.splitlines() if "(" in line and not line.strip().startswith("#"))
        grade = describe(program) if program else "fail"
        bad = disabled_calls(program, enabled_names) if program else []
        if bad:
            grade = "disabled syscall(s) not allowed in this VM: " + ", ".join(bad)
        repairs = 0
        while "strict ok" not in grade and repairs < 2 and not budget.blocked():
            repairs += 1
            fix, _r, usage, _f, _s = send(
                [{"role": "system", "content": "Only output the repaired syzkaller program. Do not use disabled calls."},
                 {"role": "user", "content": f"Target: {target}\nError:\n{grade}\nProgram:\n{program[:4000]}"}],
                "disabled", 2048, 0.2,
            )
            budget.add(usage)
            program = "\n".join(line.strip() for line in fix.splitlines() if "(" in line) or program
            grade = describe(program) if program else "fail"
            bad = disabled_calls(program, enabled_names)
            if bad:
                grade = "disabled syscall(s) not allowed in this VM: " + ", ".join(bad)
        saved = False
        written_at = None
        if "strict ok" in grade and not bad:
            atomic_write(seed_dir / f"r{round_no:02d}_s{index:03d}.syz", program)
            saved = True
            written_at = time.time()
        tried.add(target)
        if not saved and target not in failed:
            failed.append(target)
        bucket = "failed"
        if saved and repairs == 0:
            bucket = "first_try_raw_strict"
        elif saved:
            bucket = "repaired_strict"
        family = target.split("$")[0]
        rows.append({"id": target, "family": family, "bucket": bucket, "repairs": repairs, "saved": saved,
                     "disabled": bad, "written_at": written_at,
                     "completion_tokens": getattr(usage, "completion_tokens", 0) or 0})
    tried_path.write_text(json.dumps(sorted(tried)) + "\n")
    failed_path.write_text(json.dumps(sorted(set(failed))) + "\n")
    summary = {
        "mode": "syzgpt_online", "round": round_no, "cover_pcs": len(cover),
        "anchormap": len(anchormap), "corpus_snap": snap, "targets": targets, "rows": rows,
        "strict": sum(1 for row in rows if row["saved"]),
        "families": sorted({row["family"] for row in rows}),
        "rng_seed": rng_base + round_no * 10007,
        "live_call_names": len(counts),
        "triggered_at_s": triggered_at,
    }
    (instance / "rounds").mkdir(exist_ok=True)
    (instance / "rounds" / f"r{round_no:02d}.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def sample(instance: Path, elapsed: int, budget: Budget, full: bool) -> dict:
    cfg = json.loads((instance / "manager.cfg").read_text())
    base = f"http://{cfg['http']}"
    row = {"t": elapsed, "mode": instance.parent.name, "raw_pcs": "", "exec_total": "", "exec_per_s": "", "corpus": "",
           "vm_restarts": "", "submitted": "", "candidates_remaining": "", "rmb": round(budget.rmb, 4), "error": ""}
    try:
        body = http_get(base + "/rawcover", timeout=30)
        pcs = pcs_of(body)
        row["raw_pcs"] = len(pcs)
        if full:
            cover_dir = instance / "covers"
            cover_dir.mkdir(exist_ok=True)
            (cover_dir / f"t{elapsed}.txt").write_text("".join(f"{pc:#x}\n" for pc in sorted(pcs)))
        stats = json.loads(http_get(base + "/enrichstats", timeout=10))
        row["submitted"] = stats.get("submitted", "")
        row["candidates_remaining"] = stats.get("candidates_remaining", "")
    except Exception as exc:  # noqa: BLE001
        row["error"] = str(exc)[:180]
    log_stats = latest_stats(instance / "manager.log")
    row["exec_total"] = log_stats["exec_total"] if log_stats["exec_total"] is not None else ""
    row["exec_per_s"] = log_stats["exec_per_s"] if log_stats["exec_per_s"] is not None else ""
    row["corpus"] = log_stats["corpus"] if log_stats["corpus"] is not None else ""
    row["vm_restarts"] = log_stats["vm_restarts"]
    return row


def append_sample(path: Path, row: dict) -> None:
    fresh = not path.is_file()
    with path.open("a") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(row))
        if fresh:
            writer.writeheader()
        writer.writerow(row)
