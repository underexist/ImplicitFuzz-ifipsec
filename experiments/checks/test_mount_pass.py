#!/usr/bin/env python3
"""Offline checks for mount_pass: mask/fill round trip on real ext4 anchors, scope isolation, strict on filled JSON."""
import json, subprocess, sys, threading
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import closed_loop  # noqa: F401
import mount_pass as mp
bs = mp.bs; cl = mp.cl
progs = sorted((HERE / "diag/rank160/progs").iterdir())
def ok_prog(t):
    calls = bs.prog_calls(t)
    return mp.has_mount(t) and all(c in mp.MOUNT_CALLS for c in calls if c.startswith("syz_mount_image"))
mounts = [t for t in (p.read_text() for p in progs) if ok_prog(t)][:12]
enabled = {str(n) for n in json.loads((HERE / "diag/mount_smoke/instance/workdir/enabled_calls.json").read_text())}
mp.install()
res = {"n": len(mounts), "masked": 0, "roundtrip_same": 0, "strict_ok": 0, "max_masked_chars": 0, "max_raw_chars": 0}
for text in mounts:
    js = subprocess.run([str(bs.SYZ2JSON)], input=text.encode(), capture_output=True).stdout.decode()
    masked, table = mp.mask_json(js)
    res["masked"] += bool(table)
    res["max_raw_chars"] = max(res["max_raw_chars"], len(js)); res["max_masked_chars"] = max(res["max_masked_chars"], len(masked))
    assert "789c" not in masked or not table
    res["roundtrip_same"] += json.loads(mp.fill(masked, table)) == json.loads(js)
    with mp.scope(True, table):
        out = cl.strict(masked, enabled)
    res["strict_ok"] += bool(out[0] if isinstance(out, tuple) else out)
# isolation
res["slow_outside"] = bs.is_slow_call("syz_mount_image$ext4")
with mp.scope(True):
    res["slow_inside"] = bs.is_slow_call("syz_mount_image$ext4")
    res["btrfs_inside"] = bs.is_slow_call("syz_mount_image$btrfs")
    other = {}
    t = threading.Thread(target=lambda: other.setdefault("v", bs.is_slow_call("syz_mount_image$ext4"))); t.start(); t.join()
    res["slow_other_thread"] = other["v"]
res["examples_masked"] = mp.mask_syz_text(mounts[0]).count("<image omitted>")
print(json.dumps(res))
