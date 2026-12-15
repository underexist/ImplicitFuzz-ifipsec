#!/usr/bin/env python3
"""Start one syz-manager-v4 on a copy of the 12h corpus for the v4 smoke (1 VM x 2 vCPU). No LLM."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "impl"))
import suite as bs  # noqa: E402

CORPUS = bs.PHASE5 / "e2e_fuzz" / "native" / "workdir" / "corpus.db"
CORPUS_SHA = "1d80bc905148d8b2ceeb375ad2ddba2c4ea3db7f4f432da5c85f9a9e425054a5"
CPUS = [int(c) for c in sys.argv[1].split(",")]
PORT = int(sys.argv[2])
inst = HERE / "smoke_v4" / "instance"
if inst.exists():
    raise SystemExit(f"{inst} exists")
free = set(bs.free_cores())
if not set(CPUS) <= free:
    raise SystemExit(f"cores {CPUS} not idle: {sorted(free)}")
(inst / "workdir").mkdir(parents=True)
shutil.copy2(CORPUS, inst / "workdir" / "corpus.db")
assert hashlib.sha256((inst / "workdir" / "corpus.db").read_bytes()).hexdigest() == CORPUS_SHA
bs.write_cfg(inst, PORT, CPUS)
cfg = json.loads((inst / "manager.cfg").read_text())
cfg["vm"].update({"count": 1, "cpu": 2, "mem": 4096, "qemu": str(V3 / "qemu-pin.sh")})
(inst / "manager.cfg").write_text(json.dumps(cfg, indent=1) + "\n")
work = inst / "workdir"
cmd = [str(HERE / "bin" / "syz-manager-v4"), "-config", str(inst / "manager.cfg"),
       "-enrich", str(work / "enrich_seeds"), "-enrich_period", "60s", "-enrich_delay", "0"]
env = {**os.environ, "QEMU_CPUS": ",".join(map(str, CPUS)), "QEMU_MAX_S": "7200"}
proc = subprocess.Popen(["taskset", "-c", ",".join(map(str, CPUS)), *cmd], stdout=open(inst / "manager.log", "w"),
                        stderr=subprocess.STDOUT, env=env, start_new_session=True)
(inst / "manager.pid").write_text(f"{proc.pid}\n")
print("started pid", proc.pid, "cpus", CPUS, "port", PORT)
