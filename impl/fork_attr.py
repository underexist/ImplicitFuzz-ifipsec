#!/usr/bin/env python3
"""Offline fork attribution from a seed's COVER_DUMP and the frontier CFG.

Imports frontier_ranker helpers but never calls main(), so full_scope JSON
stays untouched. No VM and no model calls.
"""

from __future__ import annotations

import json
import pickle
import re
import subprocess
import sys
from collections import deque
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = Path("/home/xujunru/ImplicitFuzz-dev/experiments/phase5_global_frontier")
SRC = Path("/home/xujunru/linux-6.1-phase2b-src")
sys.path.insert(0, str(HERE))
import rank as fr  # noqa: E402

FULL = LAB / "full_scope"
KCOV = LAB / "synth_eval_v2" / "full" / "kcov"
TARGETS = LAB / "synth_eval" / "targets.json"
HEX = re.compile(r"0x[0-9a-fA-F]+")


def cover_pcs(console: Path) -> set[int]:
    text = console.read_text(errors="replace")
    start = text.find("=== COVER_DUMP ===")
    end = text.find("=== COVER_DUMP_END ===")
    chunk = text[start:end] if start >= 0 and end > start else ""
    return {int(token, 16) for token in HEX.findall(chunk)}


def load_graph() -> dict[int, dict]:
    cache = HERE / "cache" / "nodes.pkl"
    if cache.is_file():
        print(f"loaded_graph {cache}", flush=True)
        return pickle.loads(cache.read_bytes())
    sites = pickle.loads((FULL / "cache" / "sites.pkl").read_bytes())
    baseline = fr.load_baseline(FULL / "full_baseline_kcov_pcs.txt")
    hit, alignment, counts = fr.align_hit(set(sites["pcs"]), baseline)
    print(f"align={alignment} overlap={counts}", flush=True)
    nodes = fr.build_nodes(sites, hit)
    cache.parent.mkdir(exist_ok=True)
    cache.write_bytes(pickle.dumps(nodes, protocol=pickle.HIGHEST_PROTOCOL))
    return nodes


JUMP_SENSE = {
    "je": "相等",
    "jz": "为零",
    "jne": "不等",
    "jnz": "非零",
    "ja": "无符号大于",
    "jae": "无符号大于等于",
    "jb": "无符号小于",
    "jbe": "无符号小于等于",
    "jg": "有符号大于",
    "jge": "有符号大于等于",
    "jl": "有符号小于",
    "jle": "有符号小于等于",
    "js": "符号位为 1",
    "jns": "符号位为 0",
}


def disasm_jcc(addr: int) -> dict | None:
    proc = subprocess.run(
        [
            "llvm-objdump",
            "-d",
            "--no-show-raw-insn",
            f"--start-address={addr:#x}",
            f"--stop-address={addr + 16:#x}",
            str(fr.VMLINUX),
        ],
        capture_output=True,
        text=True,
    )
    for line in proc.stdout.splitlines():
        match = re.search(r"^\s*([0-9a-f]+):\s+([a-z][a-z0-9]*)\s*(.*)$", line)
        if not match:
            continue
        mnem = match.group(2)
        if mnem not in fr.JCC:
            continue
        target = re.search(r"([0-9a-f]{8,16})", match.group(3))
        return {
            "mnem": mnem,
            "target": int(target.group(1), 16) if target else None,
            "text": line.strip(),
        }
    return None


def condition_stmt(path: str, line: int, cache: dict) -> str:
    fr.source_line(path, line, cache)
    rows = cache.get(path) or []
    if not rows or line <= 0:
        return ""
    start = max(0, line - 8)
    stop = min(len(rows), line + 6)
    window = rows[start:stop]
    found = None
    best = 99
    for index, raw in enumerate(window):
        text = raw.strip()
        if re.search(r"\b(if|else if|switch|WARN_ON)\b", text):
            dist = abs((start + index + 1) - line)
            if dist < best:
                best = dist
                found = start + index
    if found is None:
        return fr.source_line(path, line, cache)
    parts = []
    for raw in rows[found : min(len(rows), found + 4)]:
        parts.append(raw.strip())
        if "{" in raw or raw.strip().endswith(";"):
            break
    return " ".join(bit for bit in parts if bit)[:300]


def untaken_direction(nodes: dict[int, dict], src: int, nxt: int) -> str:
    jcc = nodes[src].get("jcc")
    info = disasm_jcc(jcc) if jcc else None
    if not info or info["target"] is None:
        return "未走的后继没有对应的条件跳转"
    sense = JUMP_SENSE.get(info["mnem"], info["mnem"])
    succs = [pc for pc in nodes[src]["intra"] if pc in nodes]
    if not succs:
        return f"条件跳转 {info['mnem']}（{sense}）"
    taken = min(succs, key=lambda pc: abs(pc - info["target"]))
    if nxt == taken:
        return f"未走跳转边：当条件为「{sense}」时 {info['mnem']} 才会跳到前沿方向"
    return f"未走顺序边：条件不是「{sense}」、{info['mnem']} 不跳转时才会落到前沿方向"


def guard_text(nodes: dict[int, dict], src: int, cache: dict) -> tuple[str, str]:
    node = nodes[src]
    jcc = node.get("jcc")
    if jcc:
        _func, path, line = fr.symbolize([jcc])[jcc]
        text = fr.source_line(path, line, cache)
        if text:
            return f"{Path(path).name}:{line}", text
    text = fr.source_line(node["file"], node["line"], cache)
    where = f"{Path(node['file']).name}:{node['line']}" if node["file"] else fr.hex_pc(src)
    return where, text or node["function"]


def blocks_of(nodes: dict[int, dict], frontier_node: dict) -> list[int]:
    start = frontier_node["func_start"]
    name = frontier_node["function"]
    return [pc for pc, item in nodes.items() if item["func_start"] == start or item["function"] == name]


def entries_of(nodes: dict[int, dict], blocks: list[int]) -> list[int]:
    inside = set(blocks)
    reached = set()
    for pc in blocks:
        for dst in nodes[pc]["intra"]:
            if dst in inside:
                reached.add(dst)
    entries = [pc for pc in blocks if pc not in reached]
    return entries or blocks[:1]


def shortest(nodes: dict[int, dict], origins: list[int], goal: int, allowed: set[int]) -> list[int] | None:
    if goal in origins:
        return [goal]
    parent: dict[int, int] = {}
    queue = deque(origins)
    seen = set(origins)
    while queue:
        pc = queue.popleft()
        for dst in nodes[pc]["intra"]:
            if dst not in allowed or dst in seen:
                continue
            seen.add(dst)
            parent[dst] = pc
            if dst == goal:
                path = [dst]
                while path[-1] not in set(origins):
                    path.append(parent[path[-1]])
                path.reverse()
                return path
            queue.append(dst)
    return None


_CALL_CACHE: dict[str, list[dict]] = {}
GENERIC_FIELDS = {"next", "prev", "len", "flags", "list", "head", "tail", "sk", "tp"}


def dominating_condition(path: str, line: int, cache: dict) -> str:
    """Nearest if/switch/while above a call, staying inside that function."""
    fr.source_line(path, line, cache)
    rows = cache.get(path) or []
    if not rows or line <= 0:
        return ""
    start = max(1, line - 60)
    for number in range(min(line, len(rows)), 0, -1):
        raw = rows[number - 1]
        if raw and not raw[0].isspace() and re.search(r"\b([A-Za-z_]\w*)\s*\(", raw):
            start = number
            break
    for number in range(min(line, len(rows)), start - 1, -1):
        text = rows[number - 1].strip()
        if not re.search(r"\b(if|else if|switch|while)\b", text):
            continue
        parts = []
        for raw in rows[number - 1 : min(len(rows), number + 3)]:
            parts.append(raw.strip())
            if "{" in raw or raw.strip().endswith(";"):
                break
        return " ".join(bit for bit in parts if bit)[:300]
    return ""


def enclosing_function(path: str, line: int, cache: dict) -> str:
    fr.source_line(path, line, cache)
    rows = cache.get(path) or []
    for number in range(min(line, len(rows)), 0, -1):
        raw = rows[number - 1]
        if not raw or raw[0].isspace() or raw.startswith("#") or raw.startswith("*") or raw.startswith("/"):
            continue
        syscall = re.search(r"SYSCALL_DEFINE\d*\(\s*([A-Za-z_]\w*)", raw)
        if syscall:
            return syscall.group(1)
        match = re.search(r"\b([A-Za-z_]\w*)\s*\(", raw)
        if not match:
            continue
        name = match.group(1)
        if name in {"if", "while", "for", "switch", "return"}:
            continue
        return name
    return ""


def call_sites(function: str) -> list[dict]:
    if function in _CALL_CACHE:
        return _CALL_CACHE[function]
    proc = subprocess.run(
        ["rg", "-n", "--glob", "*.c", "--glob", "*.h", rf"\b{re.escape(function)}\b", str(SRC)],
        capture_output=True,
        text=True,
    )
    sites = []
    call_re = re.compile(rf"\b{re.escape(function)}\s*\(")
    for raw in proc.stdout.splitlines():
        try:
            path, num, text = raw.split(":", 2)
        except ValueError:
            continue
        stripped = text.strip()
        if stripped.startswith(("*", "//", "/*")):
            continue
        if re.search(r"\bEXPORT_SYMBOL", text):
            continue
        column0 = text[:1] not in {" ", "\t"}
        if column0 and call_re.search(text):
            continue
        if re.search(rf"^\s*\.\w+\s*=", text):
            continue
        if re.search(rf"=\s*{re.escape(function)}\s*[,;]", text) and not call_re.search(text):
            continue
        if not call_re.search(text):
            continue
        sites.append({"file": path, "line": int(num), "text": stripped[:180]})
    _CALL_CACHE[function] = sites
    return sites


def covered_functions(nodes: dict[int, dict], cover: set[int]) -> set[str]:
    names = set()
    for pc in cover:
        node = nodes.get(pc)
        if node and node.get("function"):
            names.add(node["function"])
    return names


def upstream_fork(nodes: dict[int, dict], frontier: int, cover: set[int], cache: dict) -> dict:
    """Walk callers toward a syscall entry and keep the rejecting if/switch/while."""
    target = nodes[frontier]["function"]
    reached = covered_functions(nodes, cover)
    chain = [target]
    current = target
    chosen: dict = {}
    for _hop in range(4):
        sites = call_sites(current)
        if not sites:
            break
        parsed = []
        for site in sites:
            caller = enclosing_function(site["file"], site["line"], cache)
            if not caller or caller == current:
                continue
            cond = dominating_condition(site["file"], site["line"], cache)
            parsed.append((caller in reached, bool(cond), caller, site, cond))
        if not parsed:
            break
        parsed.sort(key=lambda item: (item[0], item[1], len(item[4] or ""), item[3]["line"]), reverse=True)
        hit, _has_cond, caller, site, cond = parsed[0]
        chain.append(caller)
        if cond:
            where = f"{Path(site['file']).name}:{site['line']}"
            chosen = {
                "last_function": caller,
                "guard_at": where,
                "guard": site["text"],
                "condition": cond,
                "call_at": f"{site['file']}:{site['line']}",
                "upstream_reached": hit,
                "upstream_chain": list(reversed(chain)),
            }
            if hit or _hop == 0:
                break
        current = caller
    chosen.setdefault("upstream_chain", list(reversed(chain)))
    chosen.setdefault("upstream_reached", False)
    return chosen


def fields_of(condition: str) -> list[str]:
    found = []
    for _obj, field in re.findall(r"\b([A-Za-z_]\w*)->([A-Za-z_]\w*)", condition or ""):
        if field in GENERIC_FIELDS or field in found:
            continue
        found.append(field)
    return found[:3]


def writer_slices(condition: str, frontier_file: str, nodes: dict[int, dict], limit: int = 3) -> list[dict]:
    """Slices that write one blocking field, limited to that field's subsystem."""
    fields = fields_of(condition)
    directory = Path(frontier_file).parent if frontier_file else None
    if not fields or directory is None or not directory.is_dir():
        return []
    graph_funcs = {node.get("function") for node in nodes.values() if node.get("function")}
    found = []
    seen = set()
    for field in fields:
        pattern = (
            rf"(->{re.escape(field)}\s*=|"
            rf"INIT_[A-Z0-9_]+\([^;\n]*{re.escape(field)}|"
            rf"wq_list_add_(?:head|tail)\([^;\n]*{re.escape(field)}|"
            rf"list_add(?:_tail)?\([^;\n]*{re.escape(field)})"
        )
        proc = subprocess.run(
            ["rg", "-n", "--glob", "*.c", pattern, str(directory)],
            capture_output=True,
            text=True,
        )
        rows = []
        for raw in proc.stdout.splitlines():
            try:
                path, num, text = raw.split(":", 2)
            except ValueError:
                continue
            if re.search(rf"\b(if|while|for)\b", text) and "=" not in text:
                continue
            func = enclosing_function(path, int(num), {})
            if not func:
                continue
            key = (path, int(num))
            if key in seen:
                continue
            seen.add(key)
            rows.append((func in graph_funcs, path, int(num), func, text.strip(), field))
        rows.sort(key=lambda item: (item[0], item[3]), reverse=True)
        for in_graph, path, num, func, text, field_name in rows:
            if len(found) >= limit:
                return found
            file_rows = Path(path).read_text(errors="replace").splitlines()
            start, stop = max(1, num - 4), min(len(file_rows), num + 4)
            snippet = "\n".join(f"{index:5d} | {file_rows[index - 1]}" for index in range(start, stop + 1))
            found.append(
                {
                    "field": field_name,
                    "function": func,
                    "at": f"{path}:{num}",
                    "in_graph": in_graph,
                    "line": text[:180],
                    "slice": snippet,
                }
            )
    return found


def attribute(nodes: dict[int, dict], frontier: int, cover: set[int], cache: dict) -> dict:
    node = nodes.get(frontier)
    if node is None:
        return {"status": "frontier_not_in_graph", "distance": None}
    if frontier in cover:
        return {"status": "hit", "distance": 0, "function": node["function"]}
    blocks = set(blocks_of(nodes, node))
    covered_here = [pc for pc in blocks if pc in cover]
    origins = [pc for pc in cover if pc in nodes]
    path = shortest_any(nodes, origins, frontier)
    if path is None:
        upstream = upstream_fork(nodes, frontier, cover, cache)
        return {
            "status": "not_entered" if not covered_here else "unreachable",
            "distance": None,
            "function": node["function"],
            "covered_blocks": len(covered_here),
            "last_function": upstream.get("last_function") or "",
            "guard_at": upstream.get("guard_at") or "",
            "guard": upstream.get("guard") or "",
            "condition": upstream.get("condition") or "",
            "call_at": upstream.get("call_at") or "",
            "upstream_reached": upstream.get("upstream_reached", False),
            "upstream_chain": upstream.get("upstream_chain") or [],
        }
    covered_set = set(origins)
    src = path[0]
    nxt = path[1] if len(path) > 1 else path[0]
    for index, pc in enumerate(path[:-1]):
        if pc in covered_set and path[index + 1] not in covered_set:
            src = pc
            nxt = path[index + 1]
            break
    where, text = guard_text(nodes, src, cache)
    jcc = nodes[src].get("jcc")
    cond = ""
    if jcc:
        _func, file_path, line = fr.symbolize([jcc])[jcc]
        cond = condition_stmt(file_path, line, cache)
    if not cond:
        cond = text
    inside = src in blocks
    distance = len(path) - path.index(src) - 1
    result = {
        "status": "diverged" if inside else "diverged_at_call",
        "distance": distance,
        "function": node["function"],
        "covered_blocks": len(covered_here),
        "last_covered": fr.hex_pc(src),
        "last_function": nodes[src]["function"],
        "next_pc": fr.hex_pc(nxt),
        "frontier": fr.hex_pc(frontier),
        "guard_at": where,
        "guard": text,
        "condition": cond,
        "untaken": untaken_direction(nodes, src, nxt),
    }
    if distance == 1:
        result["writers"] = writer_slices(cond, node.get("file") or "", nodes)
    return result


def shortest_any(nodes: dict[int, dict], origins: list[int], goal: int) -> list[int] | None:
    if goal in origins:
        return [goal]
    origin = set(origins)
    parent: dict[int, int] = {}
    queue = deque(origins)
    seen = set(origins)
    while queue:
        pc = queue.popleft()
        for dst in list(nodes[pc]["intra"]) + list(nodes[pc]["calls"]):
            if dst not in nodes or dst in seen:
                continue
            seen.add(dst)
            parent[dst] = pc
            if dst == goal:
                path = [dst]
                while path[-1] not in origin:
                    path.append(parent[path[-1]])
                path.reverse()
                return path
            queue.append(dst)
    return None


def feedback_text(item: dict) -> str:
    if item.get("status") == "hit" or item.get("distance") == 0:
        return ""
    return (
        "A previous execution missed the frontier PC.\n"
        f"Last covered block: {item.get('last_covered', '')} in {item.get('last_function', '')} at {item.get('guard_at', '')}.\n"
        f"Condition at the fork: {item.get('condition') or item.get('guard') or ''}\n"
        f"Untaken direction: {item.get('untaken', '')}\n"
        f"The frontier needs the successor {item.get('next_pc', '')}.\n"
        f"Upstream chain: {' -> '.join(item.get('upstream_chain') or [])}\n"
        + "".join(
            f"Writer of {row.get('field')} in {row.get('function')} at {row.get('at')}: {row.get('line')}\n"
            for row in (item.get("writers") or [])[:3]
        )
        + "Change the program so this condition takes the missing direction.\n"
    )


def pick_console(target_id: str, hit: bool) -> Path:
    rows = json.loads((HERE / "full" / "tier1_kcov.json").read_text())
    rows += json.loads((HERE / "full" / "tier2_kcov.json").read_text())
    chosen = [row for row in rows if row["id"] == target_id and bool(row["hit"]) == hit and row.get("n_pcs", 0) > 0]
    if not chosen and hit:
        chosen = [row for row in rows if row["id"] == target_id and row["hit"]]
    if not chosen:
        raise SystemExit(f"no console for {target_id} hit={hit}")
    chosen.sort(key=lambda row: (-row.get("n_pcs", 0), row["tier"], row["rep"]))
    row = chosen[0]
    path = KCOV / row["id"] / row["tier"] / f"r{row['rep']}" / "console.log"
    return path, row


def main() -> None:
    catalog = {row["id"]: row for row in json.loads(TARGETS.read_text())}
    cases = [
        ("static-16-load_module", True),
        ("static-01-tcp_rcv_state_process", False),
        ("static-05-dev_ethtool", False),
        ("static-04-audit_receive_msg", False),
        ("static-08-io_submit_sqes", False),
        ("static-10-tcp_release_cb", False),
    ]
    print("building graph", flush=True)
    nodes = load_graph()
    cache: dict = {}
    results = []
    for target_id, want_hit in cases:
        console, row = pick_console(target_id, want_hit)
        cover = cover_pcs(console)
        frontier = int(catalog[target_id]["pc"], 16)
        item = attribute(nodes, frontier, cover, cache)
        item.update(
            {
                "id": target_id,
                "tier": row["tier"],
                "rep": row["rep"],
                "n_pcs": len(cover),
                "expect_hit": want_hit,
            }
        )
        results.append(item)
        print(f"{target_id} {item['status']} dist={item['distance']}", flush=True)
    (HERE / "kcov_div_results.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n")
    lines = [
        "# KCOV 分叉归因自检",
        "",
        "覆盖取 `console.log` 的 COVER_DUMP。图是排序器用 baseline 锚点反汇编出的函数内 `intra` 边。没有起虚拟机，也没有调用模型。",
        "",
        "| 目标 | 种子 | 状态 | 距离 | 已覆盖块 | 最后覆盖块 | 行 | 条件 | 未走方向 |",
        "|---|---|---|---:|---:|---|---|---|---|",
    ]
    for item in results:
        guard = item.get("guard_at", "")
        text = (item.get("guard") or "").replace("|", "\\|")
        cond = (item.get("condition") or "").replace("|", "\\|")
        untaken = (item.get("untaken") or "").replace("|", "\\|")
        lines.append(
            f"| {item['function'] if 'function' in item else item['id']} | {item['tier']} r{item['rep']} | "
            f"{item['status']} | {item['distance'] if item['distance'] is not None else '—'} | "
            f"{item.get('covered_blocks', '—')} | {item.get('last_covered', '—')} | {guard} {text} | {cond} | {untaken} |"
        )
    lines.append("")
    hit = next(item for item in results if item["expect_hit"])
    misses = [item for item in results if not item["expect_hit"]]
    ok_hit = hit["status"] == "hit" and hit["distance"] == 0
    ok_miss = all(item.get("guard") for item in misses) and all(
        item["distance"] for item in misses if item["status"] != "not_entered"
    )
    lines.append(f"正例 `load_module` 距离为 0：{'是' if ok_hit else '否'}。")
    lines.append(
        "五条 FAIL_V3 里，能从已覆盖块走到前沿的都有正距离和守卫行；"
        "函数和它的调用链都不在覆盖里的，标成未进入函数，并给出入口调用的源码行。"
        f" 自检{'通过' if ok_miss else '未通过'}。"
    )
    (HERE / "KCOV_DIV.md").write_text("\n".join(lines) + "\n")
    print(f"CHECK hit={ok_hit} miss={ok_miss}", flush=True)
    if not (ok_hit and ok_miss):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
