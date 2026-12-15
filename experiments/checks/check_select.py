#!/usr/bin/env python3
"""Pre-launch check: M=65 selection on h12 plus an anchormap rebuilt from the 12h corpus index (key = PC + 5)."""

from __future__ import annotations

import json
import pickle
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "impl"))
import probe as cl  # noqa: E402

PHASE5 = cl.PHASE5
INDEX = PHASE5 / "solvable_wavefront_top80" / "index" / "corpus_pc_index.json"
PROGS = PHASE5 / "parent_anchored" / "corpus" / "progs"
TOP80 = PHASE5 / "solvable_wavefront_top80" / "solvable_top80.json"
REVIEW_TOP = ("tcp_v6_do_rcv", "tcp_sendmsg_locked", "inet6_addr_add", "tc_new_tfilter", "tc_modify_qdisc", "fib6_add")
ENABLED = cl.HARNESS / "online_runner_v2" / "runs_plateau4h_n3_20261210-154709" / "native" / "rep1" / "workdir" / "enabled_calls.json"


def main() -> None:
    started = time.time()
    nodes = pickle.loads(cl.bs.NODES.read_bytes())
    cover = cl.bs.pcs_of(cl.bs.BASELINE.read_bytes()) if hasattr(cl.bs, "BASELINE") else None
    cover = cover or cl.bs.pcs_of((PHASE5 / "e2e_fuzz" / "native" / "covers" / "h12.txt").read_bytes())
    index = json.loads(INDEX.read_text())
    texts: dict[str, str] = {}
    anchormap = {}
    for pc, (ncalls, seed) in index.items():
        if seed not in texts:
            texts[seed] = (PROGS / seed).read_text(errors="replace")
        anchormap[f"{int(pc, 16) + 5:#x}"] = {"sig": seed, "calls": ncalls, "bytes": len(texts[seed]), "prog": texts[seed]}
    enabled = {str(name) for name in json.loads(ENABLED.read_text())}
    loaded = time.time()
    chosen, stats = cl.select(nodes, anchormap, cover, set(), 65, enabled)
    done = time.time()
    funcs = [row["function"] for row in chosen]
    top80 = json.loads(TOP80.read_text())
    top80_funcs = {row["function"] for row in top80}
    out = {
        "cover": len(cover), "anchormap": len(anchormap), "enabled": len(enabled),
        "load_s": round(loaded - started, 1), "select_s": round(done - loaded, 1), "stats": stats,
        "chosen": [{k: row[k] for k in ("function", "subsystem", "u_size", "marginal", "phase")} | {"parent": f"{row['parent']:#x}", "child": f"{row['child']:#x}"} for row in chosen],
        "review_top": {name: name in funcs for name in REVIEW_TOP},
        "top80_overlap_functions": sorted(top80_funcs & set(funcs)),
        "top80_overlap_edges": sum(1 for row in top80 if any(f"{c['child']:#x}" == row["child"] for c in chosen)),
    }
    (HERE / "select_check.json").write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps({k: v for k, v in out.items() if k != "chosen"}, indent=1))
    for rank, row in enumerate(out["chosen"], 1):
        print(rank, row["function"], row["subsystem"], row["u_size"], row["marginal"], row["phase"])


if __name__ == "__main__":
    main()
