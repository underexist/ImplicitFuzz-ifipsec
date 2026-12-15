#!/usr/bin/env python3
"""Online T1 -> kcov_div -> T2-R1 loop on the live /anchormap.

Selection is the solvable_wavefront_top80 universe (full_scope frontier_ranker.reachable,
CALL_DEPTH 3, stops at covered blocks) over anchormap keys minus 5. Seeds go to
<workdir>/enrich_seeds. The single-vCPU probe VM is pinned to the instance cores and is
torn down after each batch.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
LAB = Path("/home/xujunru/ImplicitFuzz-dev/experiments/phase5_global_frontier")
HARNESS = LAB / "e2e_fair_harness"
PHASE5 = LAB
REPO = LAB.parents[1]
sys.path.insert(0, str(HERE))
import suite as bs  # noqa: E402

import rank as fr  # noqa: E402
import fork as kcov_fix  # noqa: E402

KERNEL = "/home/xujunru/obj-phase2b-v11/arch/x86/boot/bzImage"
INITRAMFS = Path("/home/xujunru/p1-loop-l0-20261112/guest/initramfs.cpio.gz")
EXECPROG = Path("/home/xujunru/syzkaller-d30566576f/syzkaller/bin/linux_amd64/syz-execprog")
EXECUTOR = Path("/home/xujunru/syzkaller-d30566576f/syzkaller/bin/linux_amd64/syz-executor")
QEMU_PIN = HERE / "qemu-pin.sh"
PREFLIGHT = REPO / "tools" / "replay" / "kvm-preflight.sh"
SRC = Path("/home/xujunru/linux-6.1-phase2b-src")
SUB_CAP = 8
FUNC_CAP = 2
T1_TOKENS = 8192
T2_TOKENS = 24576
FIX_TOKENS = 8192
WORKERS = 24
PROBE_MEM = 1024
KEEP = (
    "起点 JSON 已经能成功进入目标函数到达父块，请保留起点中已有的前置初始化调用与非零提交计数"
    "（如 to_submit、vlen 等），只对阻塞分支相关的标志、字段或缺失状态调用做靶向增改。\n"
)
THINK_LIMIT = "思考推理请直击阻塞分支与缺失状态调用，严禁冗长复述源码（将思考控制在 4,000 tokens 以内），必须预留充足输出空间写出完整闭合的 JSON 代码块！\n"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# T1 and T2-R1 run up to WORKERS calls per instance; the shared base semaphore caps the process.
bs.API = threading.Semaphore(32)

INLINE = load_module("fork_inline", HERE / "fork_inline.py")


class SharedBudget(bs.Budget):
    def __init__(self, cap: float, ledger: Path) -> None:
        super().__init__(cap)
        self.by_group: dict[str, float] = {}
        self.ledger = ledger

    def charge(self, group: str, stage: str, usage) -> float:
        cost = bs.Budget.add(self, usage)
        with self.lock:
            self.by_group[group] = self.by_group.get(group, 0.0) + cost
            with self.ledger.open("a") as handle:
                handle.write(json.dumps({
                    "t": round(time.time(), 1), "group": group, "stage": stage, "rmb": round(cost, 6),
                    "prompt": getattr(usage, "prompt_tokens", 0) or 0,
                    "completion": getattr(usage, "completion_tokens", 0) or 0,
                }) + "\n")
        return cost


class GroupBudget:
    """What syzgpt_round and the closed loop see: one shared cap, per-group tally."""

    def __init__(self, shared: SharedBudget, group: str, stage: str = "") -> None:
        self.shared = shared
        self.group = group
        self.stage = stage

    def add(self, usage) -> float:
        return self.shared.charge(self.group, self.stage or self.group, usage)

    def blocked(self) -> bool:
        return self.shared.blocked()

    @property
    def rmb(self) -> float:
        return self.shared.rmb


# ---------------------------------------------------------------- selection


def resolve(path: str) -> Path:
    file = Path(path or "")
    if file.is_file():
        return file
    parts = file.parts
    for marker in ("linux-6.1-phase2b-src", "linux-6.1"):
        if marker in parts:
            alt = SRC.joinpath(*parts[parts.index(marker) + 1 :])
            if alt.is_file():
                return alt
    return file


def select(nodes: dict, anchormap: dict, cover: set[int], attempted: set[tuple[int, int]], limit: int,
           enabled: set[str]) -> tuple[list[dict], dict]:
    stats = {"anchors": 0, "drop_slow": 0, "drop_enabled": 0, "drop_empty": 0, "edges": 0,
             "children": 0, "pool": 0, "blocked": 0, "phase_a": 0, "phase_b": 0, "reach_s": 0.0}
    options: dict[int, list[tuple]] = {}
    for key, choice in anchormap.items():
        try:
            # anchormap keys are corpus Cover (next instruction); nodes and rawcover are KCOV's previous PC.
            parent = int(key, 16) - 5
        except (TypeError, ValueError):
            continue
        node = nodes.get(parent)
        if node is None or parent not in cover:
            continue
        stats["anchors"] += 1
        prog = choice.get("prog") or ""
        calls = bs.prog_calls(prog)
        if not calls:
            stats["drop_empty"] += 1
            continue
        if any(bs.is_slow_call(name) for name in calls):
            stats["drop_slow"] += 1
            continue
        if any(name not in enabled for name in calls):
            stats["drop_enabled"] += 1
            continue
        ncalls = int(choice.get("calls") or len(calls))
        nbytes = int(choice.get("bytes") or len(prog))
        for child in set(node.get("intra") or []) | set(node.get("calls") or []):
            if child not in nodes or child in cover:
                continue
            options.setdefault(child, []).append((ncalls, nbytes, parent, prog, choice.get("sig") or ""))
            stats["edges"] += 1
    picked: dict[int, tuple] = {}
    for child, rows in options.items():
        rows.sort()
        for _ncalls, _nbytes, parent, prog, sig in rows:
            if (parent, child) in attempted:
                continue
            variant = bs.variant_of(prog, nodes[child].get("function") or "")
            if bs.is_slow_call(variant):
                continue
            picked[child] = (parent, prog, sig, variant)
            break
    stats["children"] = len(picked)
    started = time.time()
    universes = {}
    for child in picked:
        region = fr.reachable(nodes, child, cover)
        if region:
            universes[child] = region
    stats["reach_s"] = round(time.time() - started, 1)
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

    def quota_ok(child: int) -> bool:
        node = nodes[child]
        return (func_n.get(node.get("function") or "", 0) < FUNC_CAP
                and sub_n.get(bs.subsystem2(node.get("file") or ""), 0) < SUB_CAP)

    def condition_of(child: int) -> str:
        parent_node = nodes[picked[child][0]]
        return bs.source_window(parent_node.get("file") or "", int(parent_node.get("line") or 0), 3)

    def accept(child: int, phase: str) -> None:
        pending.discard(child)
        parent, prog, sig, variant = picked[child]
        node = nodes[child]
        function = node.get("function") or ""
        subsystem = bs.subsystem2(node.get("file") or "")
        func_n[function] = func_n.get(function, 0) + 1
        sub_n[subsystem] = sub_n.get(subsystem, 0) + 1
        marginal = gain.get(child, 0)
        for pc in universes[child]:
            if pc in covered:
                continue
            covered.add(pc)
            for other in index.get(pc, ()):
                if other in pending:
                    gain[other] -= 1
        chosen.append({
            "parent": parent, "child": child, "function": function,
            "file": node.get("file") or nodes[parent].get("file") or "",
            "line": int(node.get("line") or 0), "subsystem": subsystem,
            "condition": " ".join(condition_of(child).split())[:400],
            "anchor": prog, "sig": sig, "variant": variant,
            "u_size": len(universes[child]), "u_pcs": sorted(universes[child]),
            "marginal": marginal, "phase": phase,
        })

    while pending and len(chosen) < limit:
        best, best_gain = None, 0
        for child in pending:
            if quota_ok(child) and gain[child] > best_gain:
                best, best_gain = child, gain[child]
        if best is None or best_gain <= 0:
            break
        if bs.DROP.search(condition_of(best)):
            stats["blocked"] += 1
            pending.discard(best)
            continue
        accept(best, "A")
    stats["phase_a"] = len(chosen)
    # Greedy gain ran out before M: fill by single-target |U(c)| under the same quotas.
    for child in sorted(pending, key=lambda item: len(universes[item]), reverse=True):
        if len(chosen) >= limit:
            break
        if len(universes[child]) < 3 or not quota_ok(child):
            continue
        if bs.DROP.search(condition_of(child)):
            stats["blocked"] += 1
            continue
        accept(child, "B")
    stats["phase_b"] = len(chosen) - stats["phase_a"]
    return chosen, stats


# ---------------------------------------------------------------- prompts and model


def slice_text(path: str, line: int) -> str:
    file = resolve(path)
    if not file.is_file():
        return f"{path}:{line}\n"
    rows = file.read_text(errors="replace").splitlines()
    start, stop = max(1, line - 8), min(len(rows), line + 8)
    return "\n".join(f"{'>' if n == line else ' '} {n:5d} | {rows[n - 1]}" for n in range(start, stop + 1))


def t1_prompt(target: dict, anchor_json: str, examples: list[str], schema: str) -> str:
    body = [
        "Write one syzkaller program that crosses from the parent block into the frontier block.",
        "Return only a JSON array for json2syz.",
        'Each item is {"call": "<exact syscall variant>", "ret": "r0", "args": {<field>: <value>}}.',
        "Use $r0 to pass a resource returned by an earlier call.",
        "A trailing NUL in a fixed string is the JSON escape \\u0000.",
        "",
        f"Target: {target['function']} at {target['file']}:{target['line']}.",
        f"Frontier PC: {target['child']:#x}. Parent PC: {target['parent']:#x}.",
        f"Condition: {target.get('condition') or ''}",
        "",
        "Source slice:",
        slice_text(target["file"], int(target["line"])),
        "",
        KEEP.rstrip(),
        "",
        "起点 JSON：",
        anchor_json.rstrip() or "[]",
        "",
        "Programs from this instance's live corpus that set up the resources this call depends on:",
        "\n\n".join(examples) if examples else "(none)",
        "",
        "Relevant syscall JSON schema. Use these exact call names and field names.",
        schema,
    ]
    return "\n".join(body) + "\n"


def feedback_text(fork: dict, previous: str) -> str:
    if not fork:
        return ""
    writers = "".join(
        f"Writer of {row.get('field')} in {row.get('function')}: {row.get('line')}\n" for row in (fork.get("writers") or [])[:3]
    )
    return (
        "上一条程序已执行但没有命中前沿。\n"
        f"Reached: {fork.get('reached_at') or ''} distance={fork.get('distance')} status={fork.get('status')}.\n"
        f"Condition: {fork.get('inline_condition') or fork.get('condition') or ''}\n"
        f"Untaken: {fork.get('untaken') or ''}\n"
        "Upstream: " + " -> ".join(fork.get("upstream_chain") or []) + "\n"
        + writers
        + KEEP
        + "Previous JSON:\n"
        + (previous or "")[:12000]
        + "\n"
    )


def harvest_prompt(anchor: str, tail: str, schema: str) -> str:
    return (
        "思考输出被长度截断，没有完整 JSON。不要续写残缺片段。\n"
        "已知合法的锚定起点 JSON：\n" + (anchor or "[]")
        + "\n截断思考的最后 4000 字：\n" + (tail or "")[-4000:]
        + "\n目标调用的精确 Schema 字段：\n" + (schema or "")
        + "\n只输出一个完整闭合的 JSON 数组，放在 json 代码块里。\n"
    )


def send(budget: GroupBudget, stage: str, prompt: str, thinking: str, max_tokens: int) -> dict:
    timeout = 900 if thinking == "enabled" else 300
    started = time.time()
    last = ""
    for delay in (0, 3, 8, 15):
        if delay:
            time.sleep(delay)
        try:
            with bs.API:
                response = bs.client().chat.completions.create(
                    model=bs.MODEL,
                    messages=[{"role": "user", "content": prompt}],
                    temperature=1,
                    max_tokens=max_tokens,
                    timeout=timeout,
                    extra_body={"thinking": {"type": thinking}},
                )
            choice = response.choices[0]
            message = choice.message
            extra = getattr(message, "model_extra", None) or {}
            reasoning = getattr(message, "reasoning_content", None) or extra.get("reasoning_content") or ""
            cost = budget.shared.charge(budget.group, stage, response.usage)
            return {"ok": True, "content": message.content or "", "reasoning": reasoning,
                    "finish": choice.finish_reason or "", "completion": getattr(response.usage, "completion_tokens", 0) or 0,
                    "rmb": cost, "seconds": round(time.time() - started, 1)}
        except Exception as exc:  # noqa: BLE001
            last = f"{type(exc).__name__}: {str(exc)[:200]}"
    return {"ok": False, "content": "", "reasoning": "", "finish": "error", "completion": 0, "rmb": 0.0,
            "error": last, "seconds": round(time.time() - started, 1)}


def json_of(reply: dict) -> str:
    raw = bs.parsed_array(reply.get("content") or "")
    if not raw and reply.get("reasoning"):
        raw = bs.parsed_array((reply.get("reasoning") or "") + "\n" + (reply.get("content") or ""))
    return raw


def strict(raw: str, enabled: set[str]) -> tuple[bool, str, str]:
    if not raw:
        return False, "", "no json array"
    ok, syz, _coerced, _rules, err = bs.compile_json(raw)
    if not ok:
        return False, "", err
    grade, err, bad, slow = bs.screen_program(syz, enabled)
    if "strict ok" in grade and not bad and not slow:
        return True, syz, ""
    return False, "", err or grade


def generate(budget: GroupBudget, stage: str, prompt: str, thinking: str, max_tokens: int, anchor_json: str,
             schema: str, enabled: set[str], dump: Path) -> dict:
    """One generation plus a reasoning-tail harvest if truncated, then up to two non-thinking repairs."""
    row = {"stage": stage, "calls": 0, "rmb": 0.0, "truncated": False, "harvested": False, "repairs": 0,
           "strict": False, "syz": "", "json": "", "error": ""}
    if budget.blocked():
        row["error"] = "cap"
        return row
    reply = send(budget, stage, prompt, thinking, max_tokens)
    row["calls"] += 1
    row["rmb"] += reply["rmb"]
    row["completion"] = reply.get("completion", 0)
    row["finish"] = reply.get("finish")
    trace = [{"kind": "gen", **{k: v for k, v in reply.items() if k != "reasoning"}, "reasoning_chars": len(reply.get("reasoning") or "")}]
    if not reply["ok"]:
        row["error"] = reply.get("error") or "api"
        dump.write_text(json.dumps({"prompt": prompt, "trace": trace}, ensure_ascii=False) + "\n")
        return row
    raw = json_of(reply)
    row["truncated"] = reply["finish"] == "length" or not raw
    if row["truncated"] and thinking == "enabled" and not budget.blocked():
        row["harvested"] = True
        again = send(budget, stage + "-harvest", harvest_prompt(anchor_json, reply.get("reasoning") or reply.get("content") or "", schema),
                     "disabled", FIX_TOKENS)
        row["calls"] += 1
        row["rmb"] += again["rmb"]
        trace.append({"kind": "harvest", **{k: v for k, v in again.items() if k != "reasoning"}})
        raw = json_of(again) or raw
    ok, syz, err = strict(raw, enabled)
    while not ok and row["repairs"] < 2 and not budget.blocked():
        row["repairs"] += 1
        if raw:
            body = prompt + "\n上一版 JSON 被拒绝。只修报告的字段，输出一个 JSON 数组。\n" + err + "\n" + raw[:8000]
        else:
            body = harvest_prompt(anchor_json, reply.get("reasoning") or reply.get("content") or "", schema)
        fix = send(budget, stage + "-repair", body, "disabled", FIX_TOKENS)
        row["calls"] += 1
        row["rmb"] += fix["rmb"]
        trace.append({"kind": f"repair{row['repairs']}", **{k: v for k, v in fix.items() if k != "reasoning"}, "error_in": err[:400]})
        raw = json_of(fix) or raw
        ok, syz, err = strict(raw, enabled)
    row.update({"strict": ok, "syz": syz, "json": raw[:16000], "error": "" if ok else err[:400]})
    dump.parent.mkdir(parents=True, exist_ok=True)
    dump.write_text(json.dumps({"prompt": prompt, "trace": trace, "final": row}, ensure_ascii=False) + "\n")
    return row


def schema_for(names: list[str]) -> str:
    ordered = []
    for name in names:
        if name not in ordered:
            ordered.append(name)
    ordered = ordered[:12]
    if not ordered:
        return ""
    proc = subprocess.run([str(bs.DUMP), *ordered], capture_output=True, text=True)
    if proc.returncode != 0:
        kept = []
        for name in ordered:
            one = subprocess.run([str(bs.DUMP), name], capture_output=True, text=True)
            if one.returncode == 0:
                kept.append(one.stdout.strip())
        return "\n".join(kept)[:16000]
    return proc.stdout[:16000]


# ---------------------------------------------------------------- probe VM

_BASE_LOCK = threading.Lock()

INIT = r"""#!/bin/sh
BB=/bin/busybox
$BB mkdir -p /proc /sys /dev /tmp /sys/kernel/debug
$BB mount -t proc proc /proc
$BB mount -t sysfs sys /sys
$BB mount -t devtmpfs dev /dev
$BB mount -t tmpfs tmpfs /tmp
$BB mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null
$BB mknod -m 666 /dev/null c 1 3 2>/dev/null || true
$BB ifconfig lo 127.0.0.1 up 2>/dev/null
$BB echo "=== PROBE_READY ==="
for f in $($BB ls /progs | $BB sort); do
  n=${f%.syz}
  $BB rm -f /tmp/cov*
  $BB echo "=== PROBE_BEGIN $n ==="
  $BB timeout __TIMEOUT__ /syz-execprog -executor=/syz-executor -repeat=1 -procs=1 -threaded=0 -sandbox=none -cover -coverfile=/tmp/cov /progs/$f >/tmp/out 2>&1
  rc=$?
  $BB echo "=== PROBE_COVER $n ==="
  $BB cat /tmp/cov_prog* 2>/dev/null | $BB sort -u
  $BB echo "=== PROBE_END $n rc=$rc ==="
done
$BB echo "=== PROBE_ALL_DONE ==="
$BB poweroff -f
while true; do $BB sleep 3600; done
"""


def base_tree(cache_dir: Path) -> Path:
    tree = cache_dir / "initramfs_base"
    with _BASE_LOCK:
        if (tree / ".done").is_file():
            return tree
        if tree.exists():
            shutil.rmtree(tree)
        tree.mkdir(parents=True)
        subprocess.run(f"gzip -dc {INITRAMFS} | cpio -id 2>/dev/null", shell=True, cwd=tree, check=False)
        (tree / ".done").write_text("ok\n")
    return tree


def pack(stage: Path, dest: Path) -> None:
    subprocess.run(f"find . | cpio -o -H newc 2>/dev/null | gzip -1 > {dest}", shell=True, cwd=stage, check=True)


class Probe:
    """Single-vCPU KCOV probe VM pinned inside the instance's own cores."""

    def __init__(self, instance: Path, cpus: list[int], tag: str, log) -> None:
        self.instance = instance
        self.cpus = cpus
        self.dir = instance / "probe" / tag
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log = log
        self.proc: subprocess.Popen | None = None

    def run(self, programs: list[tuple[str, str]], on_result, per_prog_s: int = 15, max_boots: int = 4) -> dict:
        """programs: (name, syz text). on_result(name, pcs, rc, crashed) is called as each one finishes."""
        left = [item for item in programs]
        done: set[str] = set()
        boots = []
        for boot in range(max_boots):
            if not left:
                break
            boots.append(self._boot(boot, left, on_result, done, per_prog_s))
            left = [item for item in programs if item[0] not in done]
        for name, _text in left:
            on_result(name, set(), -1, True)
            done.add(name)
        return {"boots": boots, "programs": len(programs), "done": len(done)}

    def _boot(self, boot: int, programs, on_result, done: set[str], per_prog_s: int) -> dict:
        stage = self.dir / f"stage{boot}"
        if stage.exists():
            shutil.rmtree(stage)
        shutil.copytree(base_tree(self.instance.parent.parent / "probe_cache"), stage, symlinks=True)
        (stage / ".done").unlink(missing_ok=True)
        shutil.copy2(EXECPROG, stage / "syz-execprog")
        shutil.copy2(EXECUTOR, stage / "syz-executor")
        (stage / "progs").mkdir()
        for name, text in programs:
            (stage / "progs" / f"{name}.syz").write_text(text if text.endswith("\n") else text + "\n")
        (stage / "init").write_text(INIT.replace("__TIMEOUT__", str(per_prog_s)))
        os.chmod(stage / "init", 0o755)
        os.chmod(stage / "syz-execprog", 0o755)
        os.chmod(stage / "syz-executor", 0o755)
        cpio = self.dir / f"boot{boot}.cpio.gz"
        pack(stage, cpio)
        shutil.rmtree(stage)
        console = self.dir / f"console{boot}.log"
        limit = 120 + per_prog_s * len(programs) + 60
        pre = subprocess.run(["bash", str(PREFLIGHT), str(self.dir / "kvm-acl-resets.log")], capture_output=True, text=True)
        if pre.returncode != 0:
            self.log(f"probe preflight failed {pre.stdout.strip()[:200]}")
        env = {**os.environ, "QEMU_CPUS": ",".join(str(cpu) for cpu in self.cpus), "QEMU_MAX_S": str(limit)}
        cmd = ["bash", str(QEMU_PIN), "-machine", "q35", "-enable-kvm", "-cpu", "host", "-m", str(PROBE_MEM), "-smp", "1",
               "-kernel", KERNEL, "-initrd", str(cpio),
               "-append", "console=ttyS0 root=/dev/ram rdinit=/init nokaslr panic=1 oops=panic",
               "-nographic", "-no-reboot", "-display", "none", "-net", "none"]
        started = time.time()
        with console.open("wb") as out:
            self.proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        self.log(f"probe boot{boot} pid={self.proc.pid} cpus={self.cpus} progs={len(programs)}")
        offset = 0
        buf = ""
        current = None
        cover_lines: list[str] = []
        in_cover = False
        crashed_name = None
        try:
            while True:
                alive = self.proc.poll() is None
                with console.open("rb") as handle:
                    handle.seek(offset)
                    chunk = handle.read()
                offset += len(chunk)
                buf += chunk.decode(errors="replace")
                lines = buf.split("\n")
                buf = lines.pop()
                for line in lines:
                    line = line.rstrip("\r")
                    match = re.search(r"=== PROBE_(BEGIN|COVER|END) (\S+)(?: rc=(-?\d+))? ===", line)
                    if match:
                        kind, name = match.group(1), match.group(2)
                        if kind == "BEGIN":
                            current, cover_lines, in_cover = name, [], False
                        elif kind == "COVER":
                            in_cover = True
                        else:
                            in_cover = False
                            pcs = {int(tok, 16) for tok in cover_lines if tok.startswith("0x")}
                            done.add(name)
                            on_result(name, pcs, int(match.group(3) or 0), False)
                            current = None
                        continue
                    if in_cover:
                        token = line.strip()
                        if re.fullmatch(r"0x[0-9a-fA-F]+", token):
                            cover_lines.append(token)
                    if current and ("Kernel panic" in line or "BUG: " in line):
                        crashed_name = current
                if not alive:
                    break
                if time.time() - started > limit + 30:
                    break
                time.sleep(1)
        finally:
            self.stop()
        if crashed_name is None and current is not None:
            crashed_name = current
        if crashed_name and crashed_name not in done:
            done.add(crashed_name)
            on_result(crashed_name, set(), -2, True)
        cpio.unlink(missing_ok=True)
        return {"boot": boot, "seconds": round(time.time() - started, 1), "crashed": crashed_name}

    def stop(self) -> None:
        proc = self.proc
        if proc is None or proc.poll() is not None:
            self.proc = None
            return
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except ProcessLookupError:
            pass
        for _ in range(20):
            if proc.poll() is not None:
                break
            time.sleep(0.5)
        if proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=10)
        self.proc = None


def fork_of(nodes: dict, want: int, got: set[int], cache: dict) -> dict:
    fork = kcov_fix.attribute(nodes, want, got, cache)
    if fork.get("status") != "hit":
        addr = None
        if fork.get("last_covered"):
            src = int(fork["last_covered"], 16)
            addr = (nodes.get(src) or {}).get("jcc") or src
        if addr is not None:
            cond, frames = INLINE.real_condition(addr, cache)
            fork["inline_condition"] = cond or fork.get("condition") or ""
            if frames:
                top = frames[0]
                fork["reached_at"] = f"{top['function']} {Path(top['file']).name}:{top['line']}"
    fork.pop("writers_slices", None)
    return fork


def align(raw: set[int], baseline: set[int]) -> set[int]:
    minus = {pc - 5 for pc in raw}
    return minus if len(minus & baseline) > len(raw & baseline) else raw


# ---------------------------------------------------------------- one closed-loop round


def closedloop_round(instance: Path, cpus: list[int], nodes: dict, shared: SharedBudget, limit: int, round_no: int,
                     triggered_at: float | None = None, log=print) -> dict:
    t0 = time.time()
    group = instance.parent.name
    base = f"http://{json.loads((instance / 'manager.cfg').read_text())['http']}"
    cover = bs.pcs_of(bs.http_get(base + "/rawcover"))
    anchormap = json.loads(bs.http_get(base + "/anchormap"))
    enabled = bs.runtime_enabled(instance)
    rdir = instance / f"round_{round_no:02d}"
    snap = bs.snapshot_corpus(instance / "workdir", rdir)
    programs = bs.live_programs(rdir, anchormap)
    attempted_path = instance / "attempted.json"
    attempted: set[tuple[int, int]] = set()
    if attempted_path.is_file():
        attempted = {tuple(item) for item in json.loads(attempted_path.read_text()).get("edges") or []}
    targets, select_stats = select(nodes, anchormap, cover, attempted, limit, enabled)
    t_select = time.time()
    log(f"{group} r{round_no} selected {len(targets)} in {t_select - t0:.0f}s stats={select_stats}")
    syz_dep, call_dep = bs.load_deps()
    seed_dir = instance / "workdir" / "enrich_seeds"
    gen_dir = rdir / "gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    known = set(cover)
    known_lock = threading.Lock()
    prepared = []
    for index, target in enumerate(targets):
        tid = f"t{index:03d}"
        proc = subprocess.run([str(bs.SYZ2JSON)], input=target["anchor"].encode(), capture_output=True)
        anchor_json = proc.stdout.decode(errors="replace")[:6000] if proc.returncode == 0 else "[]"
        examples = bs.shortest_examples(target["variant"], programs, syz_dep, call_dep)
        schema = schema_for(bs.prog_calls(target["anchor"]) + [target["variant"]])
        prompt = t1_prompt(target, anchor_json, examples, schema)
        (gen_dir / f"{tid}.prompt.txt").write_text(prompt)
        prepared.append({"id": tid, "target": target, "anchor_json": anchor_json, "schema": schema, "prompt": prompt})
    rows = {item["id"]: {
        "id": item["id"], "function": item["target"]["function"], "subsystem": item["target"]["subsystem"],
        "parent": f"{item['target']['parent']:#x}", "child": f"{item['target']['child']:#x}",
        "u_size": item["target"]["u_size"], "u_pcs": item["target"]["u_pcs"], "phase": item["target"]["phase"],
        "marginal": item["target"]["marginal"], "variant": item["target"]["variant"], "stages": {},
    } for item in prepared}
    t1_budget = GroupBudget(shared, group, "T1")

    def run_t1(item):
        out = generate(t1_budget, "T1", item["prompt"], "disabled", T1_TOKENS, item["anchor_json"], item["schema"],
                       enabled, gen_dir / f"{item['id']}.T1.json")
        return item["id"], out

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        t1 = dict(pool.map(run_t1, prepared))
    t_t1 = time.time()
    log(f"{group} r{round_no} T1 strict {sum(1 for r in t1.values() if r['strict'])}/{len(t1)} in {t_t1 - t_select:.0f}s rmb={shared.rmb:.3f}")

    by_id = {item["id"]: item for item in prepared}
    results: dict[str, dict] = {}

    def record(stage: str, write_on_delta: bool):
        def on_result(name: str, pcs: set[int], rc: int, crashed: bool) -> None:
            tid = name.split("-")[0]
            item = by_id[tid]
            got = align(pcs, known)
            with known_lock:
                delta = got - known
                if delta:
                    known.update(delta)
            want = item["target"]["child"]
            reached_p = item["target"]["parent"] in got
            hit = want in got
            if crashed or rc not in (0,):
                grade = "FAIL_V2"
            elif hit:
                grade = "PASS_V3"
            elif not got:
                grade = "empty"
            else:
                grade = "FAIL_V3"
            path = (rdir / "probe" / f"{name}.pcs")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("".join(f"{pc:#x}\n" for pc in sorted(got)))
            written = None
            syz = (rdir / "probe" / f"{name}.syz").read_text() if (rdir / "probe" / f"{name}.syz").is_file() else ""
            if write_on_delta and delta and syz and not name.endswith("-anchor"):
                bs.atomic_write(seed_dir / f"r{round_no:02d}_{name}.syz", syz)
                written = round(time.time(), 1)
            results[name] = {"stage": stage, "grade": grade, "rc": rc, "crashed": crashed, "pcs": len(got),
                             "delta": len(delta), "reached_p": reached_p, "hit_c": hit, "written_at": written}
            log(f"{group} r{round_no} probe {name} {grade} p={reached_p} c={hit} d={len(delta)} rc={rc}")
        return on_result

    batch = []
    for tid, out in t1.items():
        if out["strict"]:
            name = f"{tid}-T1"
            (rdir / "probe").mkdir(parents=True, exist_ok=True)
            (rdir / "probe" / f"{name}.syz").write_text(out["syz"])
            batch.append((name, out["syz"]))
        else:
            # No strict T1 seed: run the anchor so T2-R1 still gets fork feedback.
            name = f"{tid}-anchor"
            (rdir / "probe").mkdir(parents=True, exist_ok=True)
            (rdir / "probe" / f"{name}.syz").write_text(by_id[tid]["target"]["anchor"])
            batch.append((name, by_id[tid]["target"]["anchor"]))
    probe1 = {}
    if batch:
        probe = Probe(instance, cpus, f"r{round_no:02d}_a", log)
        probe1 = probe.run(batch, record("T1", True))
    t_p1 = time.time()
    log(f"{group} r{round_no} probe1 {len(batch)} progs in {t_p1 - t_t1:.0f}s")

    cache: dict = {}
    t2_jobs = []
    for item in prepared:
        tid = item["id"]
        res = results.get(f"{tid}-T1") or results.get(f"{tid}-anchor")
        if res and res["hit_c"] and res["stage"] == "T1" and f"{tid}-T1" in results:
            continue
        fork = {}
        previous = t1[tid]["json"] if t1[tid]["strict"] else ""
        name = f"{tid}-T1" if f"{tid}-T1" in results else f"{tid}-anchor"
        if res and res["grade"] == "FAIL_V3":
            got = {int(line, 16) for line in (rdir / "probe" / f"{name}.pcs").read_text().split() if line}
            try:
                fork = fork_of(nodes, item["target"]["child"], got, cache)
            except Exception as exc:  # noqa: BLE001
                fork = {"status": "attribution_error", "error": str(exc)[:200]}
            if name.endswith("anchor") and not previous:
                previous = item["anchor_json"]
        rows[tid]["fork"] = {k: v for k, v in fork.items() if k != "writers"}
        rows[tid]["fork_writers"] = len(fork.get("writers") or [])
        prompt = item["prompt"] + "\n" + feedback_text(fork, previous) + THINK_LIMIT
        t2_jobs.append((item, prompt))
    t_fork = time.time()
    t2_budget = GroupBudget(shared, group, "T2-R1")

    def run_t2(job):
        item, prompt = job
        out = generate(t2_budget, "T2-R1", prompt, "enabled", T2_TOKENS, item["anchor_json"], item["schema"],
                       enabled, gen_dir / f"{item['id']}.T2.json")
        if out["strict"]:
            name = f"{item['id']}-T2"
            (rdir / "probe" / f"{name}.syz").write_text(out["syz"])
            bs.atomic_write(seed_dir / f"r{round_no:02d}_{name}.syz", out["syz"])
            out["written_at"] = round(time.time(), 1)
        return item["id"], out

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        t2 = dict(pool.map(run_t2, t2_jobs))
    t_t2 = time.time()
    log(f"{group} r{round_no} T2-R1 strict {sum(1 for r in t2.values() if r['strict'])}/{len(t2)} in {t_t2 - t_fork:.0f}s rmb={shared.rmb:.3f}")
    batch = [(f"{tid}-T2", out["syz"]) for tid, out in t2.items() if out["strict"]]
    probe2 = {}
    if batch:
        probe = Probe(instance, cpus, f"r{round_no:02d}_b", log)
        probe2 = probe.run(batch, record("T2-R1", False))
    t_p2 = time.time()
    for tid, row in rows.items():
        for stage, gen in (("T1", t1.get(tid)), ("T2-R1", t2.get(tid))):
            if gen is None:
                continue
            key = f"{tid}-{'T1' if stage == 'T1' else 'T2'}"
            row["stages"][stage] = {k: v for k, v in gen.items() if k not in {"syz", "json"}}
            row["stages"][stage]["probe"] = results.get(key)
        if f"{tid}-anchor" in results:
            row["anchor_probe"] = results[f"{tid}-anchor"]
        probes = [results.get(f"{tid}-T1"), results.get(f"{tid}-T2")]
        strict_any = any(gen and gen.get("strict") for gen in (t1.get(tid), t2.get(tid)))
        row["level"] = (
            "hit_c" if any(p and p["hit_c"] for p in probes)
            else "reached_p" if any(p and p["reached_p"] for p in probes)
            else "strict" if strict_any else "failed"
        )
        row["delta"] = sum((p or {}).get("delta", 0) for p in probes)
        row["saved"] = bool(any(p and p.get("written_at") for p in probes) or (t2.get(tid) or {}).get("written_at"))
        row["rmb"] = round(sum((gen or {}).get("rmb", 0) for gen in (t1.get(tid), t2.get(tid))), 4)
    for target in targets:
        attempted.add((target["parent"], target["child"]))
    attempted_path.write_text(json.dumps({"edges": [list(item) for item in sorted(attempted)]}) + "\n")
    levels: dict[str, int] = {}
    for row in rows.values():
        levels[row["level"]] = levels.get(row["level"], 0) + 1
    summary = {
        "mode": "implicit_closedloop", "round": round_no, "targets": len(targets), "cover_pcs": len(cover),
        "anchormap": len(anchormap), "corpus_snap": snap, "select_stats": select_stats,
        "triggered_at_s": triggered_at,
        "strict": sum(1 for row in rows.values() if any((s or {}).get("strict") for s in row["stages"].values())),
        "t1_strict": sum(1 for r in t1.values() if r["strict"]),
        "t2_jobs": len(t2_jobs), "t2_strict": sum(1 for r in t2.values() if r["strict"]),
        "t1_truncated": sum(1 for r in t1.values() if r.get("truncated")),
        "t2_truncated": sum(1 for r in t2.values() if r.get("truncated")),
        "levels": levels, "probe_delta": len(known - cover),
        "written": len(list(seed_dir.glob(f"r{round_no:02d}_*.syz"))),
        "timing_s": {"select": round(t_select - t0, 1), "t1": round(t_t1 - t_select, 1), "probe1": round(t_p1 - t_t1, 1),
                     "fork": round(t_fork - t_p1, 1), "t2": round(t_t2 - t_fork, 1), "probe2": round(t_p2 - t_t2, 1),
                     "total": round(t_p2 - t0, 1)},
        "probe_boots": {"a": probe1.get("boots"), "b": probe2.get("boots")},
        "rmb_group": round(shared.by_group.get(group, 0.0), 4),
        "rows": list(rows.values()),
    }
    (instance / "rounds").mkdir(exist_ok=True)
    (instance / "rounds" / f"r{round_no:02d}.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    shutil.rmtree(rdir / "progs", ignore_errors=True)
    log(f"{group} r{round_no} done levels={levels} delta={summary['probe_delta']} total={summary['timing_s']['total']}s")
    return summary
