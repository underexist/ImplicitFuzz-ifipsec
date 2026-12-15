#!/usr/bin/env python3
"""Full-kernel frontier ranker. Does not touch the five-subsystem results.

Anchors are functions that contain a baseline KCOV PC. Their direct callees
are disassembled out to call depth 3. Two generic noise rules (display paths,
warning/bug cold blocks) apply only when building the filtered pool.
"""

from __future__ import annotations

import argparse
import json
import pickle
import random
import re
import subprocess
import time
from collections import defaultdict
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
VMLINUX = Path("/home/xujunru/obj-phase2b-v11/vmlinux")
SITES = HERE / "cache" / "sites.pkl"
TRACE = "__sanitizer_cov_trace_pc"
CALL_DEPTH = 3
TOPS = (20, 50)
RANDOM_N = 20
RANDOM_REPEATS = 10
RANDOM_SEEDS = [20261207 + i for i in range(RANDOM_REPEATS)]

WARN_CALL = re.compile(
    r"^(warn_slowpath\w*|__warn|__warn_printk|__bug|BUG|kasan_report|"
    r"__kasan_report|__asan_report\w*|__ubsan_handle\w*|panic)$"
)
SHOW_NAME = re.compile(r"(^|_)(seq_show|proc_show|show)$")
WARN_LINE = re.compile(r"WARN_ON|BUG_ON|WARN\s*\(|BUG\s*\(|pr_warn|__warn_printk")
ERR_NAME = re.compile(r"(error|fail|cleanup|destroy|free|put_|drop_|kill_)", re.I)
JCC = {
    "ja", "jae", "jb", "jbe", "jc", "je", "jg", "jge", "jl", "jle", "jna",
    "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge", "jnl", "jnle", "jno",
    "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo", "js", "jz", "jrcxz",
}
JMP = {"jmp", "jmpq"}
RET = {"ret", "retq", "retl"}
CALL = {"call", "callq"}
STOP = {"ud2", "ud1", "int3", "hlt"}
LINE_RE = re.compile(
    r"^([0-9a-f]+):\s+(?:[0-9a-f]{2}\s+)+\s*([a-z][a-z0-9.]*)\s*(.*)$",
    re.I,
)
HEADER_RE = re.compile(r"^([0-9a-f]+) <([^>]+)>:$", re.I)
TARGET_RE = re.compile(r"(?:0x)?([0-9a-f]{8,16})\b", re.I)
SYM_RE = re.compile(r"<([^>]+)>")
NEG_RE = re.compile(r"\$(-?0x[0-9a-f]+|-?\d+)", re.I)


def hex_pc(value: int) -> str:
    return f"{value:#018x}"


def parse_imm(text: str) -> int | None:
    match = NEG_RE.search(text)
    if not match:
        return None
    try:
        return int(match.group(1), 0)
    except ValueError:
        return None


def negative_errno(text: str) -> bool:
    if "(" in text:
        return False
    value = parse_imm(text)
    if value is None or "%" not in text:
        return False
    if value > 0xFFFFFFFF:
        value -= 1 << 64
    elif value > 0x7FFFFFFF:
        value -= 1 << 32
    return -4095 <= value <= -1


def subsystem_of(path: str) -> str:
    parts = Path(path).parts
    for index, part in enumerate(parts):
        if part in {"linux-6.1-phase2b-src", "linux-6.1"} and index + 1 < len(parts):
            return parts[index + 1]
    return parts[0] if parts else "unknown"


def is_show(name: str, path: str) -> bool:
    if SHOW_NAME.search(name or ""):
        return True
    norm = (path or "").replace("\\", "/")
    if any(piece in norm for piece in ("/fs/proc/", "/fs/debugfs/", "/kernel/debug/")):
        return True
    base = Path(norm).name
    return "procfs" in base or "debugfs" in base


def warn_line(text: str) -> bool:
    if not text:
        return False
    if WARN_LINE.search(text):
        return True
    return "unlikely" in text and bool(re.search(r"warn|bug|BUG|WARN", text))


def scan_sites() -> dict:
    started = time.time()
    elf = ELFFile(open(VMLINUX, "rb"))
    trace_addr = None
    functions = []
    for sym in elf.get_section_by_name(".symtab").iter_symbols():
        if sym.name == TRACE:
            trace_addr = sym["st_value"]
        if sym["st_info"]["type"] != "STT_FUNC":
            continue
        start = sym["st_value"]
        size = sym["st_size"]
        if start == 0 or size <= 0 or not sym.name:
            continue
        if ".cold" in sym.name or ".unlikely" in sym.name:
            continue
        functions.append((start, start + size, sym.name))
    functions.sort()
    if trace_addr is None:
        raise SystemExit("missing __sanitizer_cov_trace_pc")
    pcs = []
    for section in elf.iter_sections():
        if "unlikely" in section.name:
            continue
        if section["sh_type"] != "SHT_PROGBITS" or not (section["sh_flags"] & 0x4):
            continue
        data = section.data()
        base = section["sh_addr"]
        start = 0
        while True:
            index = data.find(b"\xe8", start)
            if index < 0 or index + 5 > len(data):
                break
            rel = int.from_bytes(data[index + 1 : index + 5], "little", signed=True)
            if base + index + 5 + rel == trace_addr:
                pcs.append(base + index)
            start = index + 1
    pcs.sort()
    print(f"trace_sites={len(pcs)} functions={len(functions)} scan_s={time.time() - started:.1f}", flush=True)
    return {"pcs": pcs, "functions": functions, "trace_addr": trace_addr}


def function_at(functions: list[tuple[int, int, str]], pc: int) -> tuple[int, int, str] | None:
    lo, hi = 0, len(functions)
    while lo < hi:
        mid = (lo + hi) // 2
        if functions[mid][0] <= pc:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        return None
    start, end, name = functions[lo - 1]
    if start <= pc < end:
        return start, end, name
    return None


def clusters_for(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not ranges:
        return []
    ranges = sorted(ranges)
    groups = [[ranges[0][0], ranges[0][1]]]
    for start, end in ranges[1:]:
        if start <= groups[-1][1] + 0x10000:
            groups[-1][1] = max(groups[-1][1], end)
        else:
            groups.append([start, end])
    return [(item[0], item[1]) for item in groups]


def collect_insns(clusters: list[tuple[int, int]], wanted: dict[int, str]) -> dict[int, list[dict]]:
    found: dict[int, list[dict]] = {}
    current: int | None = None
    buf: list[dict] = []

    def flush() -> None:
        nonlocal buf, current
        if current is not None and buf:
            found[current] = buf
        buf = []

    for start, end in clusters:
        proc = subprocess.Popen(
            [
                "llvm-objdump",
                "-d",
                f"--start-address={start:#x}",
                f"--stop-address={end:#x}",
                str(VMLINUX),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        assert proc.stdout is not None
        for raw in proc.stdout:
            header = HEADER_RE.match(raw.strip())
            if header:
                addr = int(header.group(1), 16)
                name = header.group(2)
                if "+" in name and addr not in wanted:
                    continue
                flush()
                current = addr if addr in wanted else None
                continue
            if current is None:
                continue
            match = LINE_RE.match(raw.strip())
            if not match:
                continue
            rest = match.group(3)
            token = rest.split()[0] if rest.split() else ""
            target = None
            found_target = TARGET_RE.search(rest)
            if found_target and "*" not in token:
                target = int(found_target.group(1), 16)
            symbol = None
            named = SYM_RE.search(rest)
            if named:
                symbol = named.group(1).split("+")[0]
            buf.append(
                {
                    "addr": int(match.group(1), 16),
                    "mnem": match.group(2).lower(),
                    "rest": rest,
                    "target": target,
                    "symbol": symbol,
                }
            )
        proc.wait()
        flush()
        current = None
    return found


def build_function(insns: list[dict]) -> dict | None:
    if not insns:
        return None
    by_addr = {insn["addr"]: index for index, insn in enumerate(insns)}
    leaders = {0}
    for index, insn in enumerate(insns):
        mnem = insn["mnem"]
        if mnem in JCC or mnem in JMP or mnem in RET or mnem in STOP:
            if index + 1 < len(insns):
                leaders.add(index + 1)
            if insn["target"] in by_addr and mnem not in RET and mnem not in STOP:
                leaders.add(by_addr[insn["target"]])
    ordered = sorted(leaders)
    blocks = []
    for pos, start in enumerate(ordered):
        stop = ordered[pos + 1] if pos + 1 < len(ordered) else len(insns)
        blocks.append(insns[start:stop])
    index_of = {block[0]["addr"]: index for index, block in enumerate(blocks)}
    succs: list[list[int]] = [[] for _ in blocks]
    for index, block in enumerate(blocks):
        last = block[-1]
        mnem = last["mnem"]
        if mnem in RET or mnem in STOP:
            continue
        if mnem in JMP:
            dest = index_of.get(last["target"])
            if dest is not None:
                succs[index].append(dest)
            continue
        if mnem in JCC:
            dest = index_of.get(last["target"])
            if dest is not None:
                succs[index].append(dest)
            if index + 1 < len(blocks):
                succs[index].append(index + 1)
            continue
        if index + 1 < len(blocks):
            succs[index].append(index + 1)

    kcov_pc: dict[int, int] = {}
    neg = set()
    warn = set()
    calls: dict[int, list[int]] = defaultdict(list)
    jcc_addr: dict[int, int] = {}
    for index, block in enumerate(blocks):
        trace = None
        for insn in block:
            if insn["mnem"] in CALL and insn["symbol"] == TRACE and trace is None:
                trace = insn["addr"]
            if insn["mnem"] in STOP or (insn["symbol"] and WARN_CALL.match(insn["symbol"])):
                warn.add(index)
            if insn["mnem"] in {"mov", "movl", "movq", "or", "orl", "orq"} and negative_errno(insn["rest"]):
                neg.add(index)
            if insn["mnem"] in CALL and insn["target"] and insn["symbol"] != TRACE:
                calls[index].append(insn["target"])
            if insn["mnem"] in JCC:
                jcc_addr[index] = insn["addr"]
        if trace is not None:
            kcov_pc[index] = trace
    if not kcov_pc:
        return None

    def next_kcov(origin: int) -> list[int]:
        found = []
        seen = set()
        stack = list(succs[origin])
        while stack:
            nxt = stack.pop()
            if nxt in seen:
                continue
            seen.add(nxt)
            if nxt in kcov_pc:
                found.append(kcov_pc[nxt])
            else:
                stack.extend(succs[nxt])
        return found

    edges = {}
    for index, pc in kcov_pc.items():
        intra = []
        for nxt in succs[index]:
            if nxt in kcov_pc:
                intra.append(kcov_pc[nxt])
            else:
                intra.extend(next_kcov(nxt))
        edges[pc] = intra
    if 0 in kcov_pc:
        entry = [kcov_pc[0]]
    else:
        entry = next_kcov(0)
    return {
        "kcov": edges,
        "calls": {kcov_pc[index]: targets for index, targets in calls.items() if index in kcov_pc},
        "neg": {kcov_pc[index] for index in neg if index in kcov_pc},
        "warn": {kcov_pc[index] for index in warn if index in kcov_pc},
        "jcc": {kcov_pc[index]: addr for index, addr in jcc_addr.items() if index in kcov_pc},
        "entry": entry,
    }


def symbolize(pcs: list[int]) -> dict[int, tuple[str, str, int]]:
    found: dict[int, tuple[str, str, int]] = {}
    for offset in range(0, len(pcs), 4000):
        part = pcs[offset : offset + 4000]
        proc = subprocess.run(
            ["llvm-addr2line", "-e", str(VMLINUX), "-f", "-C"],
            input="".join(f"{pc:x}\n" for pc in part),
            text=True,
            capture_output=True,
            check=True,
        )
        lines = proc.stdout.splitlines()
        for index, pc in enumerate(part):
            func = lines[2 * index].strip() if 2 * index < len(lines) else "??"
            loc = lines[2 * index + 1].strip() if 2 * index + 1 < len(lines) else "??:0"
            row = re.search(r":(\d+)", loc)
            line_no = int(row.group(1)) if row else 0
            file = loc[: row.start()] if row else loc
            found[pc] = (func, file, line_no)
        if offset and offset % 40000 == 0:
            print(f"symbolized {offset}", flush=True)
    return found


def source_line(path: str, line: int, cache: dict[str, list[str]]) -> str:
    if line <= 0 or not path or path.startswith("??"):
        return ""
    if path not in cache:
        file = Path(path)
        if not file.is_file():
            parts = Path(path).parts
            file = Path()
            for root in (Path("/home/xujunru/linux-6.1-phase2b-src"), Path("/home/xujunru/linux-6.1")):
                for index, part in enumerate(parts):
                    if part in {"linux-6.1-phase2b-src", "linux-6.1"}:
                        file = root.joinpath(*parts[index + 1 :])
                        break
                if file.is_file():
                    break
        try:
            cache[path] = file.read_text(errors="replace").splitlines() if file.is_file() else []
        except OSError:
            cache[path] = []
    rows = cache[path]
    if not rows or line > len(rows):
        return ""
    chosen = [rows[line - 1].strip()]
    if line >= 2 and "if" not in chosen[0] and "if" in rows[line - 2]:
        chosen.insert(0, rows[line - 2].strip())
    return " | ".join(bit for bit in chosen if bit)[:220]


def load_baseline(path: Path) -> set[int]:
    return {int(line, 16) for line in path.read_text().splitlines() if line.strip()}


def align_hit(scope: set[int], baseline: set[int]) -> tuple[set[int], str, dict]:
    trials = {"call": baseline, "minus5": {pc - 5 for pc in baseline}, "plus5": {pc + 5 for pc in baseline}}
    counts = {name: len(scope & pcs) for name, pcs in trials.items()}
    best = max(counts, key=counts.get)
    return scope & trials[best], best, counts


ASYNC_NAME = re.compile(
    r"(?:^|_)(?:do_softirq|__do_softirq|tasklet_action|tasklet_hi_action|net_rx_action|"
    r"process_one_work|worker_thread|irq_exit|do_IRQ|handle_irq_event|"
    r"blk_done_softirq|blk_mq_complete|__napi_poll|napi_poll|run_timer_softirq|"
    r"hrtimer_interrupt|irq_work_run)(?:$|_)"
)
HW_PATH = ("/drivers/nvme/", "/drivers/ata/", "/drivers/scsi/", "/block/blk-mq")
HW_NAME = re.compile(r"(?:^|_)(?:nvme_|ata_|scsi_|blk_mq_complete|blk_complete|virtio_blk_)")


def sync_block_reason(node: dict, nodes: dict | None = None) -> str | None:
    """Frontiers a single-threaded syscall sequence cannot steer.

    Async context is the function itself, or a callee whose every static
    caller is an interrupt, softirq, tasklet, or workqueue worker. Packet
    receive paths stay, because a socket syscall still reaches them.
    Physical block completion is separate from software md/loop ioctls.
    """
    name = node.get("function") or ""
    path = (node.get("file") or "").replace("\\", "/")
    if ASYNC_NAME.search(name) or path.endswith("/kernel/softirq.c") or "/kernel/workqueue.c" in path or "/kernel/irq/" in path:
        return "async_context"
    if any(part in path for part in HW_PATH) or (HW_NAME.search(name) and "/drivers/" in path):
        return "hardware_block"
    if nodes and name and _only_async_callers(nodes, name):
        return "async_writer"
    return None


def _only_async_callers(nodes: dict, function: str) -> bool:
    blocks = {pc for pc, item in nodes.items() if item.get("function") == function}
    if not blocks:
        return False
    callers = set()
    for _pc, item in nodes.items():
        if any(dst in blocks for dst in item.get("calls") or []):
            caller = item.get("function") or ""
            if caller and caller != function:
                callers.add(caller)
    if not callers:
        return False
    return all(ASYNC_NAME.search(caller) for caller in callers)


def line_key(nodes: dict, pc: int) -> tuple[str, int] | None:
    """Source location used to keep one frontier slot per file:line."""
    node = nodes.get(pc) or {}
    path = (node.get("file") or "").replace("\\", "/")
    line = int(node.get("line") or 0)
    if not path or path.startswith("??") or line <= 0:
        return None
    return path, line


def greedy_select(pool, universes: dict, nodes: dict, limit: int) -> list[int]:
    """Greedy set cover. A second edge at the same file:line does not take another slot."""
    pending = set(pool)
    covered: set[int] = set()
    used: set[tuple[str, int]] = set()
    ranked: list[int] = []

    def gain(child: int) -> int:
        return len(universes[child] - covered)

    while pending and len(ranked) < limit:
        child = max(pending, key=lambda item: (gain(item), len(universes[item]), -item))
        pending.remove(child)
        key = line_key(nodes, child)
        if key is not None and key in used:
            continue
        if key is not None:
            used.add(key)
        covered |= universes[child]
        ranked.append(child)
    return ranked


def reachable(nodes: dict, origin: int, hit: set[int]) -> set[int]:
    found = set()
    stack = [(origin, CALL_DEPTH)]
    seen = set()
    while stack:
        pc, left = stack.pop()
        state = (pc, left)
        if state in seen or pc in hit:
            continue
        seen.add(state)
        found.add(pc)
        node = nodes.get(pc)
        if node is None:
            continue
        for dst in node["intra"]:
            stack.append((dst, left))
        if left > 0:
            for dst in node["calls"]:
                stack.append((dst, left - 1))
    return found


def error_like(nodes: dict, region: set[int], lines: dict[int, str]) -> bool:
    if not region:
        return False
    bad = 0
    for pc in region:
        name = nodes[pc]["function"]
        text = lines.get(pc, "")
        if ERR_NAME.search(name) or re.search(r"return\s+-", text):
            bad += 1
    return bad * 2 >= len(region)


def build_nodes(sites: dict, hit_pcs: set[int]) -> dict[int, dict]:
    functions: list[tuple[int, int, str]] = sites["functions"]
    by_start = {start: (start, end, name) for start, end, name in functions}
    anchors = {}
    for pc in hit_pcs:
        owner = function_at(functions, pc)
        if owner is not None:
            anchors[owner[0]] = owner
    print(f"anchor_functions={len(anchors)}", flush=True)
    built: dict[int, dict] = {}
    # Anchors are distance 0. A frontier child may be the first unhit
    # callee, and U(c) still walks CALL_DEPTH more calls from there.
    wanted = dict(anchors)
    expand = CALL_DEPTH + 1
    for depth in range(expand + 1):
        missing = {start: owner for start, owner in wanted.items() if start not in built}
        if not missing:
            break
        print(f"disassemble depth={depth} functions={len(missing)}", flush=True)
        insns = collect_insns(clusters_for([(start, end) for start, end, _name in missing.values()]), missing)
        for start, owner in missing.items():
            func = build_function(insns.get(start, []))
            built[start] = func or {"kcov": {}, "calls": {}, "neg": set(), "warn": set(), "jcc": {}, "entry": []}
        if depth == expand:
            break
        for start in list(missing):
            func = built[start]
            for targets in func["calls"].values():
                for target in targets:
                    owner = function_at(functions, target)
                    if owner is not None and owner[0] not in wanted:
                        wanted[owner[0]] = owner
    print(f"disassembled={len(built)}", flush=True)
    nodes: dict[int, dict] = {}
    func_entry: dict[int, list[int]] = {}
    for start, func in built.items():
        _start, _end, name = by_start[start]
        func_entry[start] = [pc for pc in func["entry"]]
        for pc in func["kcov"]:
            nodes[pc] = {
                "function": name,
                "file": "",
                "line": 0,
                "subsystem": "unknown",
                "intra": list(func["kcov"][pc]),
                "calls": [],
                "neg": pc in func["neg"],
                "warn_insn": pc in func["warn"],
                "jcc": func["jcc"].get(pc),
                "func_start": start,
            }
    for start, func in built.items():
        for pc, targets in func["calls"].items():
            if pc not in nodes:
                continue
            for target in targets:
                owner = function_at(functions, target)
                if owner is None:
                    continue
                for entry in func_entry.get(owner[0], []):
                    if entry in nodes and entry not in nodes[pc]["calls"]:
                        nodes[pc]["calls"].append(entry)
    print(f"graph_nodes={len(nodes)} symbolizing", flush=True)
    locations = symbolize(list(nodes))
    for pc, (_func, path, line) in locations.items():
        node = nodes[pc]
        if path and not path.startswith("??"):
            node["file"] = path
            node["subsystem"] = subsystem_of(path)
        if line:
            node["line"] = line
    return nodes


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--baseline", type=Path, default=HERE / "full_baseline_kcov_pcs.txt")
    args = parser.parse_args()
    started = time.time()
    if SITES.is_file():
        sites = pickle.loads(SITES.read_bytes())
        print(f"loaded_sites trace={len(sites['pcs'])}", flush=True)
    else:
        sites = scan_sites()
        SITES.parent.mkdir(parents=True, exist_ok=True)
        SITES.write_bytes(pickle.dumps(sites))
    scope = set(sites["pcs"])
    baseline = load_baseline(args.baseline)
    hit, alignment, counts = align_hit(scope, baseline)
    print(f"align={alignment} overlap={counts} baseline={len(baseline)}", flush=True)
    nodes = build_nodes(sites, hit)
    build_s = round(time.time() - started, 1)

    parents: dict[int, list[int]] = defaultdict(list)
    raw_edges = []
    for pc, node in nodes.items():
        if pc not in hit:
            continue
        for dst in set(node["intra"]) | set(node["calls"]):
            if dst in nodes and dst not in hit:
                raw_edges.append((pc, dst))
                parents[dst].append(pc)
    print(f"raw_edges={len(raw_edges)} children={len(parents)} scoring", flush=True)

    line_cache: dict[str, list[str]] = {}
    texts = {pc: source_line(node["file"], node["line"], line_cache) for pc, node in nodes.items()}

    def show_of(pc: int) -> bool:
        node = nodes[pc]
        return is_show(node["function"], node["file"])

    def warn_of(pc: int) -> bool:
        if nodes[pc]["warn_insn"]:
            return True
        node = nodes[pc]
        source_line(node["file"], node["line"], line_cache)
        rows = line_cache.get(node["file"], [])
        line = node["line"]
        if line <= 0 or not rows:
            return False
        blob = "\n".join(rows[line - 1 : line + 3])
        if WARN_LINE.search(blob):
            return True
        return "unlikely" in blob and bool(re.search(r"warn|bug", blob, re.I))

    universes = {child: reachable(nodes, child, hit) for child in parents}
    legal = []
    dropped_small = dropped_show = dropped_warn = 0
    for child in parents:
        if len(universes[child]) <= 2:
            dropped_small += 1
            continue
        if show_of(child):
            dropped_show += 1
            continue
        if warn_of(child):
            dropped_warn += 1
            continue
        legal.append(child)
    print(
        f"legal={len(legal)} small={dropped_small} show={dropped_show} warn={dropped_warn}",
        flush=True,
    )

    ranked = greedy_select(set(legal), universes, nodes, max(TOPS))
    unions = {}
    covered: set[int] = set()
    for index, child in enumerate(ranked, 1):
        covered |= universes[child]
        if index in TOPS:
            unions[index] = len(covered)
    for size in TOPS:
        unions.setdefault(size, len(covered) if len(ranked) >= size else len(set().union(*(universes[c] for c in ranked))))

    jcc_pcs = sorted({nodes[min(parents[child])]["jcc"] or min(parents[child]) for child in ranked[:20]})
    jcc_loc = symbolize([pc for pc in jcc_pcs if pc not in texts])

    def record(rank: int, child: int) -> dict:
        parent = min(parents[child])
        node = nodes[child]
        guard = texts.get(child, "")
        jcc = nodes[parent]["jcc"]
        if jcc:
            if jcc in jcc_loc:
                _func, path, line = jcc_loc[jcc]
                branch = source_line(path, line, line_cache)
            else:
                branch = texts.get(jcc, "")
            if branch and branch not in guard:
                guard = f"{branch} || {guard}"[:220]
        return {
            "rank": rank,
            "subsystem": node["subsystem"],
            "function": node["function"],
            "file": node["file"],
            "line": node["line"],
            "pc": hex_pc(child),
            "parent_pc": hex_pc(parent),
            "u_size": len(universes[child]),
            "marginal": None,
            "guard": guard,
            "show": show_of(child),
            "warn": warn_of(child),
            "error_like": error_like(nodes, universes[child], texts),
        }

    # Marginals follow the greedy order.
    seen: set[int] = set()
    records = []
    for rank, child in enumerate(ranked, 1):
        item = record(rank, child)
        item["marginal"] = len(universes[child] - seen)
        seen |= universes[child]
        records.append(item)

    def fraction(children: list[int], pred) -> float:
        if not children:
            return 0.0
        return sum(1 for child in children if pred(child)) / len(children)

    def draw(pool_items: list, seed: int) -> dict:
        rng = random.Random(seed)
        chosen = rng.sample(pool_items, RANDOM_N) if len(pool_items) >= RANDOM_N else list(pool_items)
        children = [item[1] if isinstance(item, tuple) else item for item in chosen]
        union: set[int] = set()
        for child in children:
            union |= universes[child]
        return {
            "seed": seed,
            "union": len(union),
            "show_fraction": fraction(children, show_of),
            "error_fraction": fraction(children, lambda child: error_like(nodes, universes[child], texts)),
            "warn_fraction": fraction(children, warn_of),
        }

    raw_rows = [draw(raw_edges, seed) for seed in RANDOM_SEEDS]
    filt_rows = [draw(legal, seed) for seed in RANDOM_SEEDS]

    def summarize(rows: list[dict]) -> dict:
        unions_ = [row["union"] for row in rows]
        mean = sum(unions_) / len(unions_)
        var = sum((value - mean) ** 2 for value in unions_) / len(unions_)
        return {
            "mean_union": mean,
            "stdev_union": var ** 0.5,
            "mean_show": sum(row["show_fraction"] for row in rows) / len(rows),
            "mean_error": sum(row["error_fraction"] for row in rows) / len(rows),
            "mean_warn": sum(row["warn_fraction"] for row in rows) / len(rows),
            "rows": rows,
        }

    top20 = records[:20]
    top50 = records[:50]
    stats = {
        "baseline_pcs": len(baseline),
        "trace_sites": len(scope),
        "in_scope_hit": len(hit),
        "alignment": alignment,
        "overlap_trials": counts,
        "graph_nodes": len(nodes),
        "raw_edges": len(raw_edges),
        "raw_children": len(parents),
        "dropped_small": dropped_small,
        "dropped_show": dropped_show,
        "dropped_warn": dropped_warn,
        "legal": len(legal),
        "wall_s": build_s,
        "static20_union": unions.get(20, 0),
        "static50_union": unions.get(50, 0),
        "static20_show": fraction([int(item["pc"], 16) for item in top20], show_of),
        "static20_error": fraction([int(item["pc"], 16) for item in top20], lambda child: error_like(nodes, universes[child], texts)),
        "static50_show": fraction([int(item["pc"], 16) for item in top50], show_of),
        "static50_error": fraction([int(item["pc"], 16) for item in top50], lambda child: error_like(nodes, universes[child], texts)),
        "random_raw": summarize(raw_rows),
        "random_filtered": summarize(filt_rows),
    }
    (HERE / "top20_frontiers.json").write_text(json.dumps(top20, indent=2) + "\n")
    (HERE / "top50_frontiers.json").write_text(json.dumps(top50, indent=2) + "\n")
    (HERE / "ranker_stats.json").write_text(json.dumps(stats, indent=2) + "\n")
    print(
        f"RANK_DONE raw={len(raw_edges)} legal={len(legal)} "
        f"top20={stats['static20_union']} top50={stats['static50_union']} "
        f"raw_mean={stats['random_raw']['mean_union']:.1f} "
        f"filt_mean={stats['random_filtered']['mean_union']:.1f} wall={build_s}",
        flush=True,
    )


if __name__ == "__main__":
    main()
