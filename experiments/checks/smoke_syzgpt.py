#!/usr/bin/env python3
"""5-target offline smoke on a copy of the 12h corpus. Cap 0.1 RMB. No VM."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import suite as bs  # noqa: E402
import syzgpt as sf  # noqa: E402

CORPUS = bs.PHASE5 / "e2e_fuzz" / "native" / "workdir" / "corpus.db"
CORPUS_SHA = "1d80bc905148d8b2ceeb375ad2ddba2c4ea3db7f4f432da5c85f9a9e425054a5"
ENABLED = bs.HARNESS / "online_runner_v2" / "runs_plateau4h_n3_20261210-154709" / "native" / "rep1" / "workdir" / "enabled_calls.json"


def main() -> None:
    root = HERE / "smoke_syzgpt_faithful"
    inst = root / "instance"
    for old in (inst, root / "enrich_seeds"):
        if old.exists():
            shutil.rmtree(old)
    (inst / "workdir").mkdir(parents=True)
    db = inst / "corpus_copy.db"
    shutil.copy2(CORPUS, db)
    assert hashlib.sha256(db.read_bytes()).hexdigest() == CORPUS_SHA
    shutil.copy2(ENABLED, inst / "workdir" / "enabled_calls.json")
    progs = inst / "progs"
    subprocess.run([str(bs.SYZDB), "-os", "linux", "-arch", "amd64", "unpack", str(db), str(progs)], check=True, capture_output=True)
    budget = bs.Budget(0.1)
    out = sf.round_(inst, budget, 1, 20261211, max_gen=5, live_programs_dir=progs, seed_dir=root / "enrich_seeds")
    print("pool", out["pool"], "covered", out["covered_calls"], "enabled", out["enabled"], "rmb", round(budget.rmb, 4), "calls", budget.calls)
    for row in out["rows"]:
        print(json.dumps({k: row.get(k) for k in ("id", "layers_syz", "layers_call", "shots", "shot_from_def_progs", "repair_tool",
                                                  "repair_changed", "after_tool", "llm_repairs", "level", "nonstrict_ok", "strict_ok", "saved", "contains_target", "detail")}))
    print("levels", out["levels"], "nonstrict_ok", out["nonstrict_ok"], "strict_ok", out["strict_ok"], "saved", out["saved"],
          "llm_repair_calls", out["llm_repair_calls"])
    for seed in sorted((root / "enrich_seeds").glob("*.syz")):
        print(seed.name, sf.strict_check.describe(seed.read_text()).splitlines()[0])


if __name__ == "__main__":
    main()
