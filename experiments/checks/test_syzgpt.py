#!/usr/bin/env python3
"""Offline tests. No model calls, no VM."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import strict as sc  # noqa: E402
import syzgpt as sf  # noqa: E402

NONSTRICT = "strict fail: wrong int arg *prog.BufferType\nline #2:112: ioctl$X(...)\nnonstrict ok calls=2"
STRICT = "strict ok calls=2"


def test_exact_strict() -> None:
    assert sc.is_strict(STRICT)
    assert not sc.is_strict(NONSTRICT)
    assert "strict ok" in NONSTRICT  # the old substring test was wrong on this input
    assert sc.is_nonstrict_only(NONSTRICT)
    assert not sc.is_nonstrict_only(STRICT)
    assert not sc.is_strict("")


def test_describe_real_programs() -> None:
    good = "r0 = socket$inet6_tcp(0xa, 0x1, 0x0)\nclose(r0)\n"
    bad = "r0 = openat(0xffffffffffffff9c, &(0x7f0000000000)='./file0\\x00', 0x0, 0x0)\n" \
          "ioctl$BTRFS_IOC_ENCODED_READ(r0, 0x944c4020, &(0x7f0000000100)={" + ", ".join(["0x0"] * 64) + "})\n"
    enabled = {"socket$inet6_tcp", "close", "openat", "ioctl$BTRFS_IOC_ENCODED_READ"}
    assert sc.grade_program(good, enabled, sf.prog_calls)[0] == "strict"
    assert sc.grade_program(bad, enabled, sf.prog_calls)[0] == "nonstrict"
    assert sc.grade_program(good, {"close"}, sf.prog_calls)[0] == "disabled"


def test_original_prompt_loaded() -> None:
    assert "Syz program syntax" in sf.PROMPTS.SYS_PROMPT_SYZ_SYNTAX_SIMP
    assert sf.RETRIEVAL.DEP_LAYER == 3
    assert len(sf.RETRIEVAL.DEF_PROGS) == 6


def test_def_progs_fill_when_no_examples() -> None:
    call_dep, syz_dep = sf.load_deps()
    msgs, _query, info = sf.build_messages("socket$inet6_tcp", call_dep, syz_dep, {}, [], [])
    assert msgs[0]["role"] == "system"
    assert len(info["shots"]) == 3
    assert info["shot_from_def_progs"] == 3
    assert msgs[-1]["content"].count("socket$inet6_tcp") >= 2


def test_prev_context() -> None:
    call_dep, syz_dep = sf.load_deps()
    msgs, query, info = sf.build_messages("close", call_dep, syz_dep, {}, [], ["getpid()"])
    assert info["prev_context"] and "failure experience" in query and "getpid()" in query


def test_repair_tool() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        fixed, note = sf.syz_repair('r0 = socket$inet6_tcp(0xa, 0x1, 0x0)\nclose(r0)\n', Path(tmp))
    assert "Repair success" in note and "close(r0)" in fixed


if __name__ == "__main__":
    names = [name for name in dict(globals()) if name.startswith("test_")]
    for name in names:
        globals()[name]()
        print("PASS", name)
    print(f"ALL_PASS {len(names)}")
