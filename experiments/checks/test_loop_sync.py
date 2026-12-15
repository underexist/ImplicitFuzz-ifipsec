#!/usr/bin/env python3
"""The v5 arms fire round 1 together even when their triage finishes at different times (no VMs, no API)."""
import json, sys, tempfile, threading, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import campaign as w

fired = {}
own = {"implicit_v5": 2.0, "implicit_v5_boost": 0.2}

def fake_wait(started, spec, when):
    if when is None:
        time.sleep(own[spec["group"]])
    return time.time() - started

def fake_round(path, cpus, nodes, shared, limit, number, at, log):
    fired[path.name] = (time.time(), at)

w.wait_until, w.iv5.closedloop_round, w.log = fake_wait, fake_round, lambda *_: None
w.iv5.PLAN = ((1, 0, 80),)
with tempfile.TemporaryDirectory() as tmp:
    specs = []
    for g in w.V5_GROUPS:
        (Path(tmp) / g).mkdir()
        specs.append({"group": g, "cpus": [0], "path": Path(tmp) / g})
    w.V5_READY.clear()
    w.V5_READY.update({s["group"]: threading.Event() for s in specs})
    started = time.time()
    threads = [threading.Thread(target=w.implicit_v5_worker, args=(s, {}, type("B", (), {"blocked": lambda self: False, "rmb": 0.0})(), started)) for s in specs]
    [t.start() for t in threads]
    [t.join() for t in threads]
    gap = abs(fired["implicit_v5"][0] - fired["implicit_v5_boost"][0])
    trig = {s["group"]: json.loads((s["path"] / "trigger.json").read_text()) for s in specs}
    print("fire gap s", round(gap, 2), trig)
    assert gap < 1.5, gap
    assert trig["implicit_v5_boost"]["own_triage_s"] < 1 and trig["implicit_v5_boost"]["trigger_s"] >= 1.9
print("ok")
