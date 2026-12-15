#!/usr/bin/env python3
"""Exact strict check for `syz-describe check` output.

The old test `"strict ok" in grade` also matched `nonstrict ok calls=N`, so a program that
only parses in NonStrict mode was treated as strict. Here a line must start with `strict ok`.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
DESCRIBE = HERE.parent / "bin" / "syz-describe"  # repository bin/, not committed


def is_strict(grade: str) -> bool:
    return any(line.strip().startswith("strict ok") for line in (grade or "").splitlines())


def is_nonstrict_only(grade: str) -> bool:
    lines = [line.strip() for line in (grade or "").splitlines()]
    return not is_strict(grade) and any(line.startswith("nonstrict ok") for line in lines)


def describe(program: str) -> str:
    proc = subprocess.run([str(DESCRIBE), "check"], input=program.encode(), capture_output=True)
    return (proc.stdout or proc.stderr).decode(errors="replace").strip()


def grade_program(program: str, enabled: set[str], calls_of) -> tuple[str, str, list[str]]:
    """Return (level, detail, disabled). level is strict, nonstrict, fail or disabled."""
    bad = [name for name in dict.fromkeys(calls_of(program)) if name not in enabled]
    if bad:
        return "disabled", "disabled syscall(s) not allowed in this VM: " + ", ".join(bad), bad
    grade = describe(program)
    if is_strict(grade):
        return "strict", grade, []
    if is_nonstrict_only(grade):
        return "nonstrict", grade, []
    return "fail", grade, []
