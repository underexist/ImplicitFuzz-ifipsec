#!/usr/bin/env python3
"""Zero-cost full-pool check for syzgpt_faithful: build the original prompt for every target in
enabled - covered, several RNG seeds each, with no model call. Also replays the crash with the
unfiltered dependency table and checks that one failing target no longer voids a round."""
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import syzgpt as sf  # noqa: E402

PROGS = Path(sys.argv[1])
ENABLED = Path(sys.argv[2])
SEEDS = range(int(sys.argv[3]) if len(sys.argv) > 3 else 5)

rindex, covered = sf.reverse_index(PROGS)
enabled = {str(n) for n in json.loads(ENABLED.read_text())}
pool = sorted(enabled - covered)
call_dep, syz_dep = sf.load_deps()
_c, dropped_call = sf.restrict_deps(json.loads(sf.CALL_DEP.read_text()), set(sf.BUILTIN))
covered_list = sorted(covered)
print(f"progs={sum(1 for _ in PROGS.iterdir())} covered_calls={len(covered)} enabled={len(enabled)} pool={len(pool)} "
      f"call_dep_dropped={dropped_call}")

# 1. reproduce the Wave 2 crash with the unfiltered table
raw_call = json.loads(sf.CALL_DEP.read_text())
crash = set()
for seed in SEEDS:
    random.seed(seed)
    for target in pool:
        try:
            sf.build_messages(target, raw_call, syz_dep, rindex, covered_list, [])
        except IndexError:
            crash.add(target)
print(f"unfiltered table: IndexError on {len(crash)} targets, e.g. {sorted(crash)[:5]}")

# 2. full pool with the fixed tables
errors, empty, shots_bad, def_fill = {}, 0, 0, 0
layers3 = 0
for seed in SEEDS:
    random.seed(seed)
    for target in pool:
        try:
            msgs, query, info = sf.build_messages(target, call_dep, syz_dep, rindex, covered_list, [])
        except Exception as exc:  # noqa: BLE001
            errors[target] = f"{type(exc).__name__}: {exc}"
            continue
        if not query or target not in query:
            empty += 1
        if len(info["shots"]) != sf.SHOT:
            shots_bad += 1
        def_fill += info["shot_from_def_progs"]
        layers3 += set(info["layers_call"]) == {1, 2, 3} or set(map(int, info["layers_call"])) == {1, 2, 3}
n = len(pool) * len(SEEDS)
print(f"fixed table: builds={n} errors={len(errors)} query_without_target={empty} shots!=3: {shots_bad} "
      f"layers_call_1..3={layers3}/{n} def_progs_slots={def_fill}/{n * sf.SHOT}")
for target, err in list(errors.items())[:5]:
    print("  ERR", target, err)

# 3. regeneration path with previous programs as context
random.seed(0)
msgs, query, info = sf.build_messages(pool[0], call_dep, syz_dep, rindex, covered_list, ["r0 = socket(0x2, 0x1, 0x0)"])
assert info["prev_context"]

# 4. one raising target must not void the round (no model call: one_target is replaced)
calls = []
def fake(target, prev, ctx, budget, gen_dir, tag):
    calls.append(target)
    if target == pool[1]:
        raise IndexError("list index out of range")
    return {"id": target, "level": "nonstrict", "saved": False, "file": None}
class NoBudget:
    rmb = 0.0
    def blocked(self):
        return False
orig = sf.one_target
sf.one_target = fake
tmp = HERE / "smoke_syzgpt_faithful" / "pool_check_instance"
import shutil
shutil.rmtree(tmp, ignore_errors=True)
(tmp / "workdir").mkdir(parents=True)
shutil.copy2(ENABLED, tmp / "workdir" / "enabled_calls.json")
try:
    out = sf.round_(tmp, NoBudget(), 1, 7, targets_override=pool[:4], max_gen=4, live_programs_dir=PROGS, seed_dir=tmp / "seeds")
finally:
    sf.one_target = orig
assert out["errors"] == 1 and len(out["rows"]) == 4 and (tmp / "rounds" / "r01.json").is_file(), out["levels"]
print(f"isolation: levels={out['levels']} errors={out['errors']} rounds file written")
ok = not errors and not empty and not shots_bad and out["errors"] == 1
print("ALL_PASS" if ok else "FAIL")
