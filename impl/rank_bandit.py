#!/usr/bin/env python3
"""Frontier selection for implicit_v4: the v3 static |U(c)| greedy plus a light bandit.

Round 1 (no bandit_state.json yet): identical to closedloop.select (CALL_DEPTH=3 reach,
func_n < 2, sub_n < 8, greedy marginal gain, then |U(c)| fill).
Round r >= 2: every earlier probed target i gets
    r_i = 0.5 * [hit c] + 0.5 * min(1, dCov_probe / 100)
Subsystem multiplier (UCB1 over subsystems, relative to the seen-subsystem mean):
    ucb_s = mean_s + C * sqrt(ln N / n_s),  w_s = clip(ucb_s / mean(ucb), 0.4, 2.0)
    an unseen subsystem keeps w_s = 1.0.
Function multiplier: w_f = 0.5 once a function has >= 2 attempts with 0 hits and 0 dCov,
else 1.0. A function with a recorded hit may take up to 3 targets per round instead of 2.
Targets are then picked greedily by marginal |U(c)| * w_s * w_f under the same quotas.
"""

from __future__ import annotations

import json
import math
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import probe as cl  # noqa: E402

bs = cl.bs
fr = cl.fr
SUB_CAP = cl.SUB_CAP
FUNC_CAP = cl.FUNC_CAP
FUNC_CAP_HIT = 3
W_MIN, W_MAX = 0.4, 2.0
UCB_C = 0.5
DEAD_FUNC_TRIES = 2
DEAD_FUNC_W = 0.5
DELTA_SCALE = 100


def reward(hit: bool, delta: int) -> float:
    return 0.5 * float(bool(hit)) + 0.5 * min(1.0, max(0, delta) / DELTA_SCALE)


def load_state(path: Path) -> dict:
    return json.loads(path.read_text()) if path.is_file() else {"rounds": [], "targets": []}


def update_state(path: Path, summary: dict) -> dict:
    """Append one finished round (closedloop rNN.json rows) to bandit_state.json."""
    state = load_state(path)
    if summary["round"] in state["rounds"]:
        return state
    for row in summary.get("rows") or []:
        hit = row.get("level") == "hit_c"
        delta = int(row.get("delta") or 0)
        state["targets"].append({
            "round": summary["round"], "id": row.get("id"), "function": row.get("function") or "",
            "subsystem": row.get("subsystem") or "unknown", "parent": row.get("parent"), "child": row.get("child"),
            "hit_c": hit, "delta": delta, "reward": round(reward(hit, delta), 4),
        })
    state["rounds"].append(summary["round"])
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=1) + "\n")
    tmp.replace(path)
    return state


def weights(state: dict | None) -> dict:
    rows = (state or {}).get("targets") or []
    subs: dict[str, dict] = {}
    funcs: dict[str, dict] = {}
    for row in rows:
        sub = subs.setdefault(row["subsystem"], {"n": 0, "sum": 0.0})
        sub["n"] += 1
        sub["sum"] += row["reward"]
        func = funcs.setdefault(row["function"], {"n": 0, "hits": 0, "delta": 0})
        func["n"] += 1
        func["hits"] += int(row["hit_c"])
        func["delta"] += row["delta"]
    total = sum(item["n"] for item in subs.values())
    for item in subs.values():
        item["mean"] = item["sum"] / item["n"]
        item["ucb"] = item["mean"] + UCB_C * math.sqrt(math.log(max(total, 2)) / item["n"])
    ref = sum(item["ucb"] for item in subs.values()) / len(subs) if subs else 1.0
    for item in subs.values():
        item["w"] = round(min(W_MAX, max(W_MIN, item["ucb"] / ref if ref > 0 else 1.0)), 4)
    for item in funcs.values():
        dead = item["n"] >= DEAD_FUNC_TRIES and item["hits"] == 0 and item["delta"] == 0
        item["w"] = DEAD_FUNC_W if dead else 1.0
        item["cap"] = FUNC_CAP_HIT if item["hits"] > 0 else FUNC_CAP
    return {"N": total, "ucb_ref": round(ref, 4), "sub": subs, "func": funcs}


def select(nodes: dict, anchormap: dict, cover: set[int], attempted: set[tuple[int, int]], limit: int,
           enabled: set[str], state: dict | None = None) -> tuple[list[dict], dict]:
    """closedloop.select with bandit multipliers; with no state it makes the same picks."""
    table = weights(state)
    stats = {"anchors": 0, "drop_slow": 0, "drop_enabled": 0, "drop_empty": 0, "edges": 0,
             "children": 0, "pool": 0, "blocked": 0, "phase_a": 0, "phase_b": 0, "reach_s": 0.0,
             "bandit_n": table["N"], "bandit_subsystems": len(table["sub"]), "bandit_ucb_ref": table["ucb_ref"]}
    options: dict[int, list[tuple]] = {}
    for key, choice in anchormap.items():
        try:
            parent = int(key, 16) - 5
        except (TypeError, ValueError):
            continue
        node = nodes.get(parent)
        if node is None or parent not in cover:
            continue
        stats["anchors"] += 1
        prog = choice.get("prog") or ""
        calls = bs.prog_calls(prog)
        if not calls:
            stats["drop_empty"] += 1
            continue
        if any(bs.is_slow_call(name) for name in calls):
            stats["drop_slow"] += 1
            continue
        if any(name not in enabled for name in calls):
            stats["drop_enabled"] += 1
            continue
        ncalls = int(choice.get("calls") or len(calls))
        nbytes = int(choice.get("bytes") or len(prog))
        for child in set(node.get("intra") or []) | set(node.get("calls") or []):
            if child not in nodes or child in cover:
                continue
            options.setdefault(child, []).append((ncalls, nbytes, parent, prog, choice.get("sig") or ""))
            stats["edges"] += 1
    picked: dict[int, tuple] = {}
    for child, rows in options.items():
        rows.sort()
        for _ncalls, _nbytes, parent, prog, sig in rows:
            if (parent, child) in attempted:
                continue
            variant = bs.variant_of(prog, nodes[child].get("function") or "")
            if bs.is_slow_call(variant):
                continue
            picked[child] = (parent, prog, sig, variant)
            break
    stats["children"] = len(picked)
    started = time.time()
    universes = {}
    for child in picked:
        region = fr.reachable(nodes, child, cover)
        if region:
            universes[child] = region
    stats["reach_s"] = round(time.time() - started, 1)
    stats["pool"] = len(universes)
    gain = {child: len(pcs) for child, pcs in universes.items()}
    index: dict[int, list[int]] = {}
    for child, pcs in universes.items():
        for pc in pcs:
            index.setdefault(pc, []).append(child)
    pending = set(universes)
    covered: set[int] = set()
    func_n: dict[str, int] = {}
    sub_n: dict[str, int] = {}
    chosen: list[dict] = []

    def keys(child: int) -> tuple[str, str]:
        node = nodes[child]
        return node.get("function") or "", bs.subsystem2(node.get("file") or "")

    def mult(child: int) -> tuple[float, float]:
        function, subsystem = keys(child)
        return (table["sub"].get(subsystem) or {}).get("w", 1.0), (table["func"].get(function) or {}).get("w", 1.0)

    def quota_ok(child: int) -> bool:
        function, subsystem = keys(child)
        cap = (table["func"].get(function) or {}).get("cap", FUNC_CAP)
        return func_n.get(function, 0) < cap and sub_n.get(subsystem, 0) < SUB_CAP

    def condition_of(child: int) -> str:
        parent_node = nodes[picked[child][0]]
        return bs.source_window(parent_node.get("file") or "", int(parent_node.get("line") or 0), 3)

    def accept(child: int, phase: str) -> None:
        pending.discard(child)
        parent, prog, sig, variant = picked[child]
        node = nodes[child]
        function, subsystem = keys(child)
        func_n[function] = func_n.get(function, 0) + 1
        sub_n[subsystem] = sub_n.get(subsystem, 0) + 1
        marginal = gain.get(child, 0)
        w_sub, w_func = mult(child)
        for pc in universes[child]:
            if pc in covered:
                continue
            covered.add(pc)
            for other in index.get(pc, ()):
                if other in pending:
                    gain[other] -= 1
        chosen.append({
            "parent": parent, "child": child, "function": function,
            "file": node.get("file") or nodes[parent].get("file") or "",
            "line": int(node.get("line") or 0), "subsystem": subsystem,
            "condition": " ".join(condition_of(child).split())[:400],
            "anchor": prog, "sig": sig, "variant": variant,
            "u_size": len(universes[child]), "u_pcs": sorted(universes[child]),
            "marginal": marginal, "phase": phase,
            "w_sub": w_sub, "w_func": w_func, "score": round(marginal * w_sub * w_func, 2),
        })

    while pending and len(chosen) < limit:
        best, best_score = None, 0.0
        for child in pending:
            if not quota_ok(child) or gain[child] <= 0:
                continue
            w_sub, w_func = mult(child)
            score = gain[child] * w_sub * w_func
            if score > best_score:
                best, best_score = child, score
        if best is None:
            break
        if bs.DROP.search(condition_of(best)):
            stats["blocked"] += 1
            pending.discard(best)
            continue
        accept(best, "A")
    stats["phase_a"] = len(chosen)
    fill = sorted(pending, key=lambda item: len(universes[item]) * mult(item)[0] * mult(item)[1], reverse=True)
    for child in fill:
        if len(chosen) >= limit:
            break
        if len(universes[child]) < 3 or not quota_ok(child):
            continue
        if bs.DROP.search(condition_of(child)):
            stats["blocked"] += 1
            continue
        accept(child, "B")
    stats["phase_b"] = len(chosen) - stats["phase_a"]
    return chosen, stats
