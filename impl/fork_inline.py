#!/usr/bin/env python3
"""Fork conditions that walk the DWARF inline stack.

Reads synth_eval_v2 coverage logs and the existing CFG cache. Does not modify them.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rank as fr  # noqa: E402
import fork_attr as old  # noqa: E402

VMLINUX = "/home/xujunru/obj-phase2b-v11/vmlinux"
CASES = [
    ("static-01-tcp_rcv_state_process", False),
    ("static-08-io_submit_sqes", False),
    ("static-10-tcp_release_cb", False),
    ("static-05-dev_ethtool", False),
]


def inline_frames(addr: int) -> list[dict]:
    proc = subprocess.run(
        ["llvm-symbolizer", "-e", VMLINUX, "-i", "-f", "-C", "--output-style=GNU"],
        input=f"{addr:#x}\n",
        capture_output=True,
        text=True,
    )
    frames = []
    lines = [line.rstrip() for line in proc.stdout.splitlines() if line.strip() and not line.startswith("??")]
    index = 0
    while index + 1 < len(lines):
        func = lines[index].strip()
        loc = lines[index + 1].strip()
        match = re.search(r":(\d+)", loc)
        line_no = int(match.group(1)) if match else 0
        path = loc[: match.start()] if match else loc
        if func and not func.startswith("??"):
            frames.append({"function": func, "file": path, "line": line_no})
        index += 2
    return frames


def looks_like_condition(text: str) -> bool:
    return bool(re.search(r"\b(if|else if|switch)\b|WARN_ON|BUG_ON", text or ""))


def frame_condition(frame: dict, cache: dict) -> str:
    text = old.condition_stmt(frame["file"], frame["line"], cache)
    if looks_like_condition(text):
        return text
    # The branch often sits on the next line of a macro or an assignment.
    rows_key = frame["file"]
    fr.source_line(frame["file"], frame["line"], cache)
    rows = cache.get(rows_key) or []
    line = frame["line"]
    if rows and 0 < line <= len(rows):
        for delta in (1, -1, 2, -2):
            other = line + delta
            if 0 < other <= len(rows) and looks_like_condition(rows[other - 1]):
                text = old.condition_stmt(frame["file"], other, cache)
                if looks_like_condition(text):
                    return text
    return ""


def real_condition(addr: int, cache: dict) -> tuple[str, list[dict]]:
    frames = inline_frames(addr)
    chosen = ""
    for frame in frames:
        text = frame_condition(frame, cache)
        if text:
            chosen = text
            frame["condition"] = text
            break
    return chosen, frames


def main() -> None:
    nodes = old.load_graph()
    catalog = {row["id"]: row for row in json.loads((ROOT / "synth_eval" / "targets.json").read_text())}
    cache: dict = {}
    results = []
    for target_id, want_hit in CASES:
        console, row = old.pick_console(target_id, want_hit)
        cover = old.cover_pcs(console)
        frontier = int(catalog[target_id]["pc"], 16)
        item = old.attribute(nodes, frontier, cover, cache)
        src = int(item["last_covered"], 16) if item.get("last_covered") else None
        jcc = nodes[src].get("jcc") if src and src in nodes else None
        condition, frames = real_condition(jcc or src or frontier, cache)
        item["inline_condition"] = condition or item.get("condition") or item.get("guard")
        item["inline_stack"] = [
            f"{frame['function']} {Path(frame['file']).name}:{frame['line']}" for frame in frames
        ]
        item["id"] = target_id
        item["tier"] = row["tier"]
        item["rep"] = row["rep"]
        results.append(item)
        print(f"{target_id} {item['status']} cond={item['inline_condition'][:80]}", flush=True)
    lines = [
        "# 内联栈上的分叉条件",
        "",
        "分叉地址用 `llvm-symbolizer -i` 展开内联帧。条件取栈上第一处 `if` / `switch` / `WARN_ON`，并保留整条内联栈。没有改 `synth_eval_v2/kcov_div.py`。",
        "",
    ]
    ok = True
    for item in results:
        cond = item.get("inline_condition") or ""
        readable = looks_like_condition(cond)
        ok = ok and readable
        lines.append(f"## {item.get('function', item['id'])}")
        lines.append("")
        lines.append(f"- 种子：{item['tier']} r{item['rep']}，距离 {item.get('distance')}")
        lines.append(f"- 旧行：{item.get('guard_at', '')} `{item.get('guard', '')}`")
        lines.append(f"- 条件：`{cond}`")
        lines.append(f"- 未走方向：{item.get('untaken', '')}")
        lines.append("- 内联栈：")
        lines.extend(f"  - {frame}" for frame in item.get("inline_stack") or [])
        lines.append("")
    lines.append(f"四条都抽出了 if/switch/WARN_ON：{'是' if ok else '否'}。")
    (HERE / "KCOV_DIV.md").write_text("\n".join(lines) + "\n")
    (HERE / "kcov_div_results.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n")
    print(f"INLINE_CHECK ok={ok}", flush=True)
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
