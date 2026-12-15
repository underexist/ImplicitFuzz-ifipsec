#!/usr/bin/env python3
"""Offline checks for implicit_v4: /anchormap?mode=dual on the smoke manager, and a round-2
bandit simulation from Wave 1 implicit R1 (read only). No LLM calls, no VM started."""
import json
import pickle
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import rank_bandit as fr4  # noqa: E402
import closed_loop_bandit as iv4  # noqa: E402

bs = fr4.bs
cl = fr4.cl
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18899
W1 = HERE.parent / "online_closedloop_v3" / "runs_closedloop_8c_plateau4h_w1_20261210-212143" / "implicit_closedloop" / "rep1"


def check_dual() -> dict:
    base = f"http://127.0.0.1:{PORT}"
    old = json.loads(bs.http_get(base + "/anchormap", timeout=120))
    dual = json.loads(bs.http_get(base + "/anchormap?mode=dual", timeout=120))
    # The corpus keeps growing between the two requests, so compare on the shared keys.
    shared = set(old) & set(dual)
    # anchorChoices breaks (calls, bytes) ties by Go map order, so the sig can differ between
    # two requests; the short criterion itself is (calls, bytes).
    same_short = sum(1 for k in shared if (dual[k]["short"]["calls"], dual[k]["short"]["bytes"]) == (old[k]["calls"], old[k]["bytes"]))
    same_sig = sum(1 for k in shared if dual[k]["short"]["sig"] == old[k]["sig"])
    drift = (len(set(old) ^ set(dual)), len(shared) - same_short)
    assert len(shared) >= 0.99 * len(old) and same_short >= 0.99 * len(shared), f"dual drift too large {drift}"
    rich = [v["rich"] for v in dual.values() if v.get("rich")]
    bad = [r for r in rich if not 3 <= r["calls"] <= 8]
    same = sum(1 for k, v in dual.items() if v.get("rich") and v["rich"]["sig"] == v["short"]["sig"])
    assert not bad and same == 0
    keys = list(old)[:1]
    progs_ok = all(bs.prog_calls(v["rich"]["prog"]) and len(bs.prog_calls(v["rich"]["prog"])) == v["rich"]["calls"] for v in dual.values() if v.get("rich"))
    enabled = bs.runtime_enabled(W1)
    usable = {}
    for k in dual:
        _p, reason = iv4.rich_for(dual, int(k, 16) - 5, enabled)
        usable[reason] = usable.get(reason, 0) + 1
    return {"keys": len(old), "dual_keys": len(dual), "shared": len(shared), "short_same_calls_bytes": same_short, "short_same_sig": same_sig, "drift_keys_short": drift, "rich": len(rich), "rich_calls_in_3_8": len(rich) - len(bad),
            "rich_equal_short": same, "rich_prog_calls_match": progs_ok, "rich_for": usable, "sample_key": keys}


def check_bandit() -> dict:
    r1 = json.loads((W1 / "rounds" / "r01.json").read_text())
    tmp = HERE / "smoke_v4" / "bandit_sim"
    tmp.mkdir(parents=True, exist_ok=True)
    path = tmp / "bandit_state.json"
    path.unlink(missing_ok=True)
    state = fr4.update_state(path, r1)
    again = fr4.update_state(path, r1)
    assert len(again["targets"]) == len(state["targets"]), "update_state is not idempotent per round"
    table = fr4.weights(state)
    for item in table["sub"].values():
        assert fr4.W_MIN <= item["w"] <= fr4.W_MAX
    rewards = [t["reward"] for t in state["targets"]]
    # hand check of the reward formula on one hit and one miss row
    for t in state["targets"]:
        assert abs(t["reward"] - (0.5 * t["hit_c"] + 0.5 * min(1, t["delta"] / 100))) < 1e-9
    subs = sorted(((k, v["n"], round(v["mean"], 3), v["w"]) for k, v in table["sub"].items()), key=lambda x: -x[3])
    dead = sorted(k for k, v in table["func"].items() if v["w"] < 1)
    cap3 = sorted(k for k, v in table["func"].items() if v["cap"] > fr4.FUNC_CAP)
    # selection replay on the Wave 1 R1 inputs: no-state picks must equal closedloop.select
    nodes = pickle.loads(bs.NODES.read_bytes())
    snap = {}
    base = f"http://127.0.0.1:{PORT}"
    anchormap = json.loads(bs.http_get(base + "/anchormap", timeout=120))
    cover = bs.pcs_of(bs.http_get(base + "/rawcover", timeout=60))
    enabled = bs.runtime_enabled(W1)
    attempted = set()
    base_pick, _ = cl.select(nodes, anchormap, cover, attempted, 50, enabled)
    r1_pick, _ = fr4.select(nodes, anchormap, cover, attempted, 50, enabled, None)
    assert [t["child"] for t in base_pick] == [t["child"] for t in r1_pick], "round 1 differs from static greedy"
    attempted = {(int(r["parent"], 16), int(r["child"], 16)) for r in r1["rows"]}
    r2_pick, r2_stats = fr4.select(nodes, anchormap, cover, attempted, 20, enabled, state)
    static2, _ = cl.select(nodes, anchormap, cover, attempted, 20, enabled)
    moved = len({t["child"] for t in r2_pick} ^ {t["child"] for t in static2}) // 2
    by_sub_r2 = {}
    for t in r2_pick:
        by_sub_r2[t["subsystem"]] = by_sub_r2.get(t["subsystem"], 0) + 1
    by_sub_static = {}
    for t in static2:
        by_sub_static[t["subsystem"]] = by_sub_static.get(t["subsystem"], 0) + 1
    return {"r1_rows": len(r1["rows"]), "hits": sum(t["hit_c"] for t in state["targets"]),
            "reward_mean": round(sum(rewards) / len(rewards), 3), "N": table["N"], "ucb_ref": table["ucb_ref"],
            "subsystems_top": subs[:6], "subsystems_bottom": subs[-4:], "func_dead": dead, "func_cap3": cap3,
            "round1_equals_static": True, "r2_picks_changed_vs_static": moved,
            "r2_by_sub": by_sub_r2, "static_by_sub": by_sub_static,
            "r2_weights_sample": [(t["function"], t["subsystem"], t["marginal"], t["w_sub"], t["w_func"], t["score"]) for t in r2_pick[:8]],
            "r2_stats": {k: r2_stats[k] for k in ("pool", "phase_a", "phase_b", "bandit_n", "bandit_subsystems")}}


if __name__ == "__main__":
    print(json.dumps({"dual": check_dual()}, ensure_ascii=False))
    print(json.dumps({"bandit": check_bandit()}, ensure_ascii=False, indent=1))
    print("ALL_PASS")
