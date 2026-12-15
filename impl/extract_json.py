#!/usr/bin/env python3
"""Pull the last balanced JSON array or object out of a model reply."""

from __future__ import annotations

import re


def extract_json(text: str) -> str:
    fenced = re.findall(r"```(?:json)?\s*([\s\S]*?)```", text or "")
    for block in reversed(fenced):
        found = _balanced(block)
        if found:
            return found
    return _balanced(text or "") or ""


def _balanced(text: str) -> str:
    start = None
    stack: list[str] = []
    quote = False
    escape = False
    begin = -1
    last = ""
    for index, ch in enumerate(text):
        if quote:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == quote:
                quote = False
            continue
        if ch in {'"', "'"}:
            quote = ch
            continue
        if ch in "[{":
            if not stack:
                begin = index
            stack.append(ch)
        elif ch in "]}":
            if not stack:
                continue
            opener = stack[-1]
            if (opener == "[" and ch == "]") or (opener == "{" and ch == "}"):
                stack.pop()
                if not stack and begin >= 0:
                    last = text[begin : index + 1]
                    begin = -1
            else:
                stack.clear()
                begin = -1
    return last
