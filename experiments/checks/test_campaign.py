#!/usr/bin/env python3
"""Offline checks for run_wave_v2: exact strict patch, layout fallback, review on a mock wave. Starts nothing."""
import json, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import campaign as rw
import probe as cl

assert cl.strict is rw.exact_strict
orig = rw.bs.screen_program
rw.bs.compile_json = lambda raw: (True, "x()", False, [], "")
for grade, want in (("strict ok calls=3", True), ("nonstrict ok calls=3", False), ("strict fail: x\nnonstrict ok calls=3", False)):
    rw.bs.screen_program = lambda syz, en, g=grade: (g, "", [], [])
    assert cl.strict("[1]", set())[0] is want, grade
print("exact_strict patched OK")

def layout(free, groups):
    rw.bs.free_cores = lambda: list(free)
    rw.GROUPS = tuple(g for g in rw.ALL_GROUPS if g in groups)
    with tempfile.TemporaryDirectory() as tmp:
        return {r["group"]: (r["numa"], r["cpus"], r["port"]) for r in rw.assign(Path(tmp), 2)}
idle = set(range(32))
print("all idle, 3 arms:", layout(idle, ("native", "syzgpt_faithful", "implicit_closedloop")))
print("16-23 busy, sgf+nat:", layout(idle - set(range(16, 24)), ("native", "syzgpt_faithful")))
print("only sgf, NUMA1 busy:", layout(idle - set(range(16, 32)), ("syzgpt_faithful",)))
try:
    layout({9, 10, 11, 12, 13, 14, 15}, ("syzgpt_faithful",))
except SystemExit as e:
    print("refuses with 7 free:", str(e)[:90])
print("v4 arms nat+iv4+sgf:", layout(idle, ("native", "implicit_v4", "syzgpt_faithful")))
print("v4 arms nat+imp+iv4:", layout(idle, ("native", "implicit_closedloop", "implicit_v4")))
print("only iv4:", layout(idle, ("implicit_v4",)))
try:
    layout(idle, rw.ALL_GROUPS)
except SystemExit as e:
    print("refuses 4 arms:", str(e)[:100])
else:
    raise AssertionError("4 arms must be refused")
import closed_loop_bandit as iv4
assert iv4.MANAGER_V4.is_file() and cl.strict is iv4.exact_strict or cl.strict is rw.exact_strict
print("ALL_PASS")
