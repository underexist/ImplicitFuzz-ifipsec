#!/usr/bin/env python3
"""Offline checks for convert_v4: blob mask/fill round trip, scope isolation, v4 compile + rescue flag."""
import json, subprocess, sys, threading
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import closed_loop as iv5
cv, mp, bs = iv5.cv, iv5.mp, iv5.bs
enabled_path = HERE / "diag/mount_smoke/instance/workdir/enabled_calls.json"
cv.install(); mp.install()
progs = sorted((HERE / "diag/rank160/progs").iterdir())
res = {"blob_progs": 0, "roundtrip_same": 0, "v4_ok_masked": 0, "max_raw": 0, "max_masked": 0}
import re
HEXRUN = re.compile(r'"[0-9a-f]{513,}"')
for p in progs:
    text = p.read_text()
    if not HEXRUN.search(text): continue
    js = subprocess.run([str(bs.SYZ2JSON)], input=text.encode(), capture_output=True).stdout.decode()
    masked, table = cv.mask_json(js)
    if not table: continue
    res["blob_progs"] += 1
    res["max_raw"] = max(res["max_raw"], len(js)); res["max_masked"] = max(res["max_masked"], len(masked))
    res["roundtrip_same"] += json.loads(cv.fill(masked, table)) == json.loads(js)
    if res["blob_progs"] <= 20:
        with cv.scope({"enabled_path": enabled_path, "blobs": table}):
            res["v4_ok_masked"] += bs.compile_json(masked)[0]
    if res["blob_progs"] >= 60: break
# rescue flag on a replay sample v2 rejects but v4 accepts
H = HERE / "j2s_replay"
s = [json.loads(l) for l in (H / "samples.jsonl").read_text().splitlines()]
a = [json.loads(l) for l in (H / "result_v2.jsonl").read_text().splitlines()]
b = [json.loads(l) for l in (H / "result_v4b.jsonl").read_text().splitlines()]
i = next(k for k in range(len(s)) if not a[k]["ok"] and b[k]["ok"])
with cv.scope({"enabled_path": enabled_path, "blobs": {}}):
    ok = bs.compile_json(s[i]["json"])[0]; res["rescue_sample"] = {"ok": ok, **(cv.last() or {})}
res["outside_scope_v2"] = bs.compile_json(s[i]["json"])[0]  # original v2 must still reject
other = {}
with cv.scope({"enabled_path": enabled_path, "blobs": {}}):
    t = threading.Thread(target=lambda: other.setdefault("ok", bs.compile_json(s[i]["json"])[0])); t.start(); t.join()
res["other_thread_v2"] = other["ok"]
print(json.dumps(res))
