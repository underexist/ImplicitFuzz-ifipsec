#!/usr/bin/env python3
"""3-target implicit_v5 round on the running diag manager (small API spend, cap 2 RMB)."""
import json, pickle, sys, time
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import closed_loop as iv5  # noqa: E402
cl, bs = iv5.cl, iv5.bs
inst = HERE / "diag" / "instance"
cpus = [int(c) for c in (inst / "cpus.txt").read_text().split(",")] if (inst / "cpus.txt").is_file() else [0, 1, 2, 3]
shared = cl.SharedBudget(2.0, HERE / "diag" / "smoke_ledger.jsonl")
nodes = pickle.loads(bs.NODES.read_bytes())
out = iv5.closedloop_round(inst, cpus, nodes, shared, 3, 1, 0.0, lambda t: print(time.strftime("%T"), t, flush=True))
print(json.dumps({k: out[k] for k in ("targets", "t1_strict", "t1_rich_jobs", "t1_rich_strict", "t2_jobs", "t2_strict", "routes", "levels",
                                       "probe_delta", "written", "timing_s", "probe_boots")}, indent=1))
print("rmb", round(shared.rmb, 4))
