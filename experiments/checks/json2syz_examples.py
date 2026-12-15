import json, re, sys, collections
from pathlib import Path
HERE = Path(__file__).resolve().parent
samples = [json.loads(l) for l in (HERE / "j2s_replay/samples.jsonl").read_text().splitlines()]
res = [json.loads(l) for l in (HERE / "j2s_replay" / ("result_" + (sys.argv[3] if len(sys.argv) > 3 else "v2") + ".jsonl")).read_text().splitlines()]
pat = sys.argv[1]; n = int(sys.argv[2]) if len(sys.argv) > 2 else 4
k = 0
for s, r in zip(samples, res):
    if r["ok"] or not re.search(pat, r["err"]): continue
    print("ERR", r["err"][:250])
    try:
        d = json.loads(r["err"].splitlines()[0]); call = d.get("call"); field = d.get("field", "")
    except Exception:
        call = field = None
    items = json.loads(s["json"])
    for it in items:
        if call and it.get("call") == call:
            txt = json.dumps(it.get("args"), ensure_ascii=False)
            top = (field or "").split(".")[0].split("[")[0]
            if top and isinstance(it.get("args"), dict) and top in it["args"]:
                txt = top + "=" + json.dumps(it["args"][top], ensure_ascii=False)
            print("   ", call, txt[:400]); break
    k += 1
    if k >= n: break
