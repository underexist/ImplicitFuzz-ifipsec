import json, pickle, subprocess, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "impl"))
import probe as cl
bs = cl.bs
P = cl.PHASE5
nodes = pickle.loads(bs.NODES.read_bytes())
cover = bs.pcs_of((P / "e2e_fuzz/native/covers/h12.txt").read_bytes())
top = json.loads((P / "solvable_wavefront_top80/solvable_top80.json").read_text())[0]
prog = (P / "solvable_wavefront_top80" / top["anchor_syz"]).read_text()
key = f"{int(top['parent'], 16) + 5:#x}"
am = {key: {"prog": prog, "calls": 2, "bytes": len(prog), "sig": "x"}}
enabled = {str(n) for n in json.loads((cl.HARNESS / "online_runner_v2/runs_plateau4h_n3_20261210-154709/native/rep1/workdir/enabled_calls.json").read_text())}
ch, st = cl.select(nodes, am, cover, set(), 5, enabled)
print("selected", [(c["function"], hex(c["child"])) for c in ch], st)
t = ch[0]
aj = subprocess.run([str(bs.SYZ2JSON)], input=t["anchor"].encode(), capture_output=True).stdout.decode()
schema = cl.schema_for(bs.prog_calls(t["anchor"]) + [t["variant"]])
prompt = cl.t1_prompt(t, aj, [], schema)
print("prompt chars", len(prompt))
Path("smoke").mkdir(exist_ok=True)
shared = cl.SharedBudget(1.0, Path("smoke/ledger.jsonl").resolve())
out = cl.generate(cl.GroupBudget(shared, "smoke", "T1"), "T1", prompt, "disabled", 8192, aj, schema, enabled, Path("smoke/t1.json").resolve())
print({k: v for k, v in out.items() if k not in ("syz", "json")}, "rmb", round(shared.rmb, 4))
print(out["syz"][:400])
