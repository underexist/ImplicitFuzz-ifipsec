#!/usr/bin/env python3
"""Fork fixes used only by parent_anchored_v2."""

from __future__ import annotations

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fork_attr as old  # noqa: E402


def attribute(nodes, frontier, cover, cache):
    item = old.attribute(nodes, frontier, cover, cache)
    if item.get("status") == "not_entered":
        fixed = _guard_before_call(item.get("call_at") or "")
        if fixed:
            item["condition"] = fixed
            item["inline_condition"] = fixed
    writers = item.get("writers") or []
    if writers:
        node = nodes.get(frontier) or {}
        item["writers"] = [row for row in writers if _same_scope(node.get("file") or "", row.get("at") or "")][:3]
    return item


def _guard_before_call(call_at: str) -> str:
    if ":" not in call_at:
        return ""
    path, line_s = call_at.rsplit(":", 1)
    try:
        line = int(line_s)
    except ValueError:
        return ""
    file = Path(path)
    if not file.is_file():
        return ""
    rows = file.read_text(errors="replace").splitlines()
    for number in range(line - 1, max(0, line - 25), -1):
        text = rows[number - 1].strip()
        if not re.search(r"\b(if|else if|while)\b", text):
            continue
        parts = [text]
        for extra in rows[number : min(len(rows), number + 2)]:
            parts.append(extra.strip())
            if "{" in extra or extra.strip().endswith(";"):
                break
        return " ".join(bit for bit in parts if bit)[:300]
    return ""


def _same_scope(frontier: str, writer_at: str) -> bool:
    frontier = frontier.replace("\\", "/")
    writer = writer_at.split(":")[0].replace("\\", "/")
    if "/io_uring/" in frontier:
        return "/io_uring/" in writer
    name = Path(frontier).name
    if name.startswith("tcp"):
        return Path(writer).name.startswith("tcp")
    return str(Path(frontier).parent) == str(Path(writer).parent)
