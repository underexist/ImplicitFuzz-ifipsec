import json
from pathlib import Path
H = Path(__file__).resolve().parent / "j2s_replay"
a = [json.loads(l) for l in (H / "result_v2.jsonl").read_text().splitlines()]
b = [json.loads(l) for l in (H / "result_v4b.jsonl").read_text().splitlines()]
lost = sum(x["ok"] and not y["ok"] for x, y in zip(a, b))
same = sum(x["ok"] and y["ok"] and x["syz"] == y["syz"] for x, y in zip(a, b))
changed = [(x, y) for x, y in zip(a, b) if x["ok"] and y["ok"] and x["syz"] != y["syz"]]
print("v2 ok", sum(x["ok"] for x in a), "v4b ok", sum(y["ok"] for y in b), "lost", lost, "identical", same, "changed", len(changed))
for x, y in changed[:3]: print(" rules", y["rules"])
