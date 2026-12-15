#!/usr/bin/env python3
"""1-target implicit_v4 round against the smoke syz-manager-v4 (cores 12,13). Cap 0.3 RMB."""
import json
import pickle
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import closed_loop_bandit as iv4  # noqa: E402

cl = iv4.cl
bs = iv4.bs
inst = HERE / "smoke_v4" / "instance"
shared = cl.SharedBudget(0.3, HERE / "smoke_v4" / "api_ledger.jsonl")
nodes = pickle.loads(bs.NODES.read_bytes())
log = lambda text: print(f"[{time.strftime('%H:%M:%S')}] {text}", flush=True)  # noqa: E731
out = iv4.closedloop_round(inst, [12, 13], nodes, shared, 1, 1, 0.0, log)
row = out["rows"][0]
print(json.dumps({k: out[k] for k in ("targets", "rich_anchors", "t1_strict", "t2_jobs", "t2_strict", "used_rich_anchor",
                                      "levels", "probe_delta", "written", "timing_s")}))
print(json.dumps({k: row.get(k) for k in ("function", "subsystem", "u_size", "w_sub", "w_func", "score", "rich_available",
                                          "used_rich_anchor", "level", "delta", "reward")}))
print("rmb", round(shared.rmb, 4), "state", json.loads((inst / "bandit_state.json").read_text())["rounds"])
