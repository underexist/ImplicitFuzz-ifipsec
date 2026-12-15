#!/usr/bin/env python3
"""implicit_v4 closed-loop round: dual anchors plus the light bandit selector.

Same pipeline as online_closedloop_v3/closedloop.closedloop_round (T1 -> probe -> kcov fork
-> T2-R1 -> probe), with three changes:
  - anchors come from syz-manager-v4 GET /anchormap?mode=dual. T1 uses only "short"
    (the same seed /anchormap returns). When T1 did not hit c and the parent PC has a
    "rich" seed (3..8 calls, largest cover, not short) with <= 8 calls and <= 1500 chars,
    T2-R1 gets it as a prerequisite-state reference. rows record used_rich_anchor.
  - targets come from frontier_ranker_v4.select; round 1 is the static |U(c)| greedy,
    later rounds read bandit_state.json, which each finished round updates.
  - the strict test is exact (a line starts with "strict ok").
closedloop.py and the v3 manager binary are not modified; this file imports them.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import probe as cl  # noqa: E402
import rank_bandit as fr4  # noqa: E402
import strict as strict_check  # noqa: E402

bs = cl.bs
MANAGER_V4 = HERE / "bin" / "syz-manager-v4"
RICH_MAX_CALLS = 8
RICH_MAX_CHARS = 1500
PLAN = ((1, 0, 50), (2, 3600, 20), (3, 7200, 20))  # (round, seconds after the first trigger, M)


def exact_strict(raw: str, enabled: set[str]) -> tuple[bool, str, str]:
    if not raw:
        return False, "", "no json array"
    ok, syz, _coerced, _rules, err = bs.compile_json(raw)
    if not ok:
        return False, "", err
    grade, err, bad, slow = bs.screen_program(syz, enabled)
    if strict_check.is_strict(grade) and not bad and not slow:
        return True, syz, ""
    return False, "", err or grade


cl.strict = exact_strict  # in memory only; closedloop.generate looks it up at call time


def start_manager(instance: Path, cpus: list[int], qemu_max_s: int, allow_existing: bool = False,
                  preload_corpus: bool = False) -> subprocess.Popen:
    """bs.start_manager with the v4 binary (adds /anchormap?mode=dual); always enrich mode."""
    work = instance / "workdir"
    exists = (work / "corpus.db").is_file()
    if preload_corpus and not exists:
        raise RuntimeError(f"{instance} is missing the preloaded corpus.db")
    if exists and not allow_existing and not preload_corpus:
        raise RuntimeError(f"{instance.name} already has corpus.db; cold start requires an empty workdir")
    cmd = [str(MANAGER_V4), "-config", str(instance / "manager.cfg"),
           "-enrich", str(work / "enrich_seeds"), "-enrich_period", "60s", "-enrich_delay", "0"]
    log = open(instance / "manager.log", "w")
    env = {**os.environ, "QEMU_CPUS": ",".join(str(cpu) for cpu in cpus), "QEMU_MAX_S": str(qemu_max_s)}
    return subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True)


def rich_for(dual: dict, parent: int, enabled: set[str]) -> tuple[str, str]:
    """(program, reason). Program is empty when no usable rich anchor exists."""
    entry = dual.get(f"{parent + 5:#x}") or {}
    rich = entry.get("rich")
    if not rich:
        return "", "none"
    prog = rich.get("prog") or ""
    calls = bs.prog_calls(prog)
    if len(calls) > RICH_MAX_CALLS:
        return "", "calls"
    if len(prog) > RICH_MAX_CHARS:
        return "", "chars"
    if any(name not in enabled for name in calls):
        return "", "disabled"
    if any(bs.is_slow_call(name) for name in calls):
        return "", "slow"
    return prog, "ok"


def rich_text(prog: str) -> str:
    return (
        "前置状态参考（同一父块的另一条语料种子，调用更多、覆盖更大，仅供参考它建立的前置状态，"
        "不要求照抄，输出仍是一个 JSON 数组）：\n" + prog.rstrip() + "\n"
    )


def closedloop_round(instance: Path, cpus: list[int], nodes: dict, shared: cl.SharedBudget, limit: int, round_no: int,
                     triggered_at: float | None = None, log=print) -> dict:
    t0 = time.time()
    group = instance.parent.name
    base = f"http://{json.loads((instance / 'manager.cfg').read_text())['http']}"
    cover = bs.pcs_of(bs.http_get(base + "/rawcover"))
    dual = json.loads(bs.http_get(base + "/anchormap?mode=dual", timeout=120))
    anchormap = {key: entry["short"] for key, entry in dual.items()}
    enabled = bs.runtime_enabled(instance)
    rdir = instance / f"round_{round_no:02d}"
    snap = bs.snapshot_corpus(instance / "workdir", rdir)
    programs = bs.live_programs(rdir, anchormap)
    attempted_path = instance / "attempted.json"
    attempted: set[tuple[int, int]] = set()
    if attempted_path.is_file():
        attempted = {tuple(item) for item in json.loads(attempted_path.read_text()).get("edges") or []}
    state_path = instance / "bandit_state.json"
    state = fr4.load_state(state_path) if round_no >= 2 else None
    targets, select_stats = fr4.select(nodes, anchormap, cover, attempted, limit, enabled, state)
    table = fr4.weights(state)
    (rdir / "bandit_weights.json").write_text(json.dumps({
        "round": round_no, "N": table["N"], "ucb_ref": table["ucb_ref"],
        "sub": {k: {kk: round(vv, 4) for kk, vv in v.items()} for k, v in table["sub"].items()},
        "func_dead": sorted(k for k, v in table["func"].items() if v["w"] < 1.0),
        "func_cap3": sorted(k for k, v in table["func"].items() if v["cap"] > fr4.FUNC_CAP),
    }, indent=1) + "\n")
    t_select = time.time()
    rich_have = sum(1 for entry in dual.values() if entry.get("rich"))
    log(f"{group} r{round_no} selected {len(targets)} in {t_select - t0:.0f}s dual={len(dual)} rich={rich_have} stats={select_stats}")
    syz_dep, call_dep = bs.load_deps()
    seed_dir = instance / "workdir" / "enrich_seeds"
    gen_dir = rdir / "gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    known = set(cover)
    known_lock = threading.Lock()
    prepared = []
    for index, target in enumerate(targets):
        tid = f"t{index:03d}"
        proc = subprocess.run([str(bs.SYZ2JSON)], input=target["anchor"].encode(), capture_output=True)
        anchor_json = proc.stdout.decode(errors="replace")[:6000] if proc.returncode == 0 else "[]"
        examples = bs.shortest_examples(target["variant"], programs, syz_dep, call_dep)
        schema = cl.schema_for(bs.prog_calls(target["anchor"]) + [target["variant"]])
        prompt = cl.t1_prompt(target, anchor_json, examples, schema)
        (gen_dir / f"{tid}.prompt.txt").write_text(prompt)
        rich, rich_reason = rich_for(dual, target["parent"], enabled)
        prepared.append({"id": tid, "target": target, "anchor_json": anchor_json, "schema": schema, "prompt": prompt,
                         "rich": rich, "rich_reason": rich_reason})
    rows = {item["id"]: {
        "id": item["id"], "function": item["target"]["function"], "subsystem": item["target"]["subsystem"],
        "parent": f"{item['target']['parent']:#x}", "child": f"{item['target']['child']:#x}",
        "u_size": item["target"]["u_size"], "u_pcs": item["target"]["u_pcs"], "phase": item["target"]["phase"],
        "marginal": item["target"]["marginal"], "variant": item["target"]["variant"],
        "w_sub": item["target"]["w_sub"], "w_func": item["target"]["w_func"], "score": item["target"]["score"],
        "rich_available": item["rich_reason"], "used_rich_anchor": False, "stages": {},
    } for item in prepared}
    t1_budget = cl.GroupBudget(shared, group, "T1")

    def run_t1(item):
        out = cl.generate(t1_budget, "T1", item["prompt"], "disabled", cl.T1_TOKENS, item["anchor_json"], item["schema"],
                          enabled, gen_dir / f"{item['id']}.T1.json")
        return item["id"], out

    with ThreadPoolExecutor(max_workers=cl.WORKERS) as pool:
        t1 = dict(pool.map(run_t1, prepared))
    t_t1 = time.time()
    log(f"{group} r{round_no} T1 strict {sum(1 for r in t1.values() if r['strict'])}/{len(t1)} in {t_t1 - t_select:.0f}s rmb={shared.rmb:.3f}")

    by_id = {item["id"]: item for item in prepared}
    results: dict[str, dict] = {}

    def record(stage: str, write_on_delta: bool):
        def on_result(name: str, pcs: set[int], rc: int, crashed: bool) -> None:
            tid = name.split("-")[0]
            item = by_id[tid]
            got = cl.align(pcs, known)
            with known_lock:
                delta = got - known
                if delta:
                    known.update(delta)
            want = item["target"]["child"]
            reached_p = item["target"]["parent"] in got
            hit = want in got
            if crashed or rc not in (0,):
                grade = "FAIL_V2"
            elif hit:
                grade = "PASS_V3"
            elif not got:
                grade = "empty"
            else:
                grade = "FAIL_V3"
            path = (rdir / "probe" / f"{name}.pcs")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("".join(f"{pc:#x}\n" for pc in sorted(got)))
            written = None
            syz = (rdir / "probe" / f"{name}.syz").read_text() if (rdir / "probe" / f"{name}.syz").is_file() else ""
            if write_on_delta and delta and syz and not name.endswith("-anchor"):
                bs.atomic_write(seed_dir / f"r{round_no:02d}_{name}.syz", syz)
                written = round(time.time(), 1)
            results[name] = {"stage": stage, "grade": grade, "rc": rc, "crashed": crashed, "pcs": len(got),
                             "delta": len(delta), "reached_p": reached_p, "hit_c": hit, "written_at": written}
            log(f"{group} r{round_no} probe {name} {grade} p={reached_p} c={hit} d={len(delta)} rc={rc}")
        return on_result

    batch = []
    for tid, out in t1.items():
        if out["strict"]:
            name = f"{tid}-T1"
            (rdir / "probe").mkdir(parents=True, exist_ok=True)
            (rdir / "probe" / f"{name}.syz").write_text(out["syz"])
            batch.append((name, out["syz"]))
        else:
            name = f"{tid}-anchor"
            (rdir / "probe").mkdir(parents=True, exist_ok=True)
            (rdir / "probe" / f"{name}.syz").write_text(by_id[tid]["target"]["anchor"])
            batch.append((name, by_id[tid]["target"]["anchor"]))
    probe1 = {}
    if batch:
        probe = cl.Probe(instance, cpus, f"r{round_no:02d}_a", log)
        probe1 = probe.run(batch, record("T1", True))
    t_p1 = time.time()
    log(f"{group} r{round_no} probe1 {len(batch)} progs in {t_p1 - t_t1:.0f}s")

    cache: dict = {}
    t2_jobs = []
    for item in prepared:
        tid = item["id"]
        res = results.get(f"{tid}-T1") or results.get(f"{tid}-anchor")
        if res and res["hit_c"] and res["stage"] == "T1" and f"{tid}-T1" in results:
            continue
        fork = {}
        previous = t1[tid]["json"] if t1[tid]["strict"] else ""
        name = f"{tid}-T1" if f"{tid}-T1" in results else f"{tid}-anchor"
        if res and res["grade"] == "FAIL_V3":
            got = {int(line, 16) for line in (rdir / "probe" / f"{name}.pcs").read_text().split() if line}
            try:
                fork = cl.fork_of(nodes, item["target"]["child"], got, cache)
            except Exception as exc:  # noqa: BLE001
                fork = {"status": "attribution_error", "error": str(exc)[:200]}
            if name.endswith("anchor") and not previous:
                previous = item["anchor_json"]
        rows[tid]["fork"] = {k: v for k, v in fork.items() if k != "writers"}
        rows[tid]["fork_writers"] = len(fork.get("writers") or [])
        prompt = item["prompt"] + "\n" + cl.feedback_text(fork, previous)
        if item["rich"]:
            prompt += rich_text(item["rich"])
            rows[tid]["used_rich_anchor"] = True
        prompt += cl.THINK_LIMIT
        (gen_dir / f"{tid}.T2.prompt.txt").write_text(prompt)
        t2_jobs.append((item, prompt))
    t_fork = time.time()
    t2_budget = cl.GroupBudget(shared, group, "T2-R1")

    def run_t2(job):
        item, prompt = job
        out = cl.generate(t2_budget, "T2-R1", prompt, "enabled", cl.T2_TOKENS, item["anchor_json"], item["schema"],
                          enabled, gen_dir / f"{item['id']}.T2.json")
        if out["strict"]:
            name = f"{item['id']}-T2"
            (rdir / "probe" / f"{name}.syz").write_text(out["syz"])
            bs.atomic_write(seed_dir / f"r{round_no:02d}_{name}.syz", out["syz"])
            out["written_at"] = round(time.time(), 1)
        return item["id"], out

    with ThreadPoolExecutor(max_workers=cl.WORKERS) as pool:
        t2 = dict(pool.map(run_t2, t2_jobs))
    t_t2 = time.time()
    used_rich = sum(1 for row in rows.values() if row["used_rich_anchor"])
    log(f"{group} r{round_no} T2-R1 strict {sum(1 for r in t2.values() if r['strict'])}/{len(t2)} used_rich_anchor={used_rich} "
        f"in {t_t2 - t_fork:.0f}s rmb={shared.rmb:.3f}")
    batch = [(f"{tid}-T2", out["syz"]) for tid, out in t2.items() if out["strict"]]
    probe2 = {}
    if batch:
        probe = cl.Probe(instance, cpus, f"r{round_no:02d}_b", log)
        probe2 = probe.run(batch, record("T2-R1", False))
    t_p2 = time.time()
    for tid, row in rows.items():
        for stage, gen in (("T1", t1.get(tid)), ("T2-R1", t2.get(tid))):
            if gen is None:
                continue
            key = f"{tid}-{'T1' if stage == 'T1' else 'T2'}"
            row["stages"][stage] = {k: v for k, v in gen.items() if k not in {"syz", "json"}}
            row["stages"][stage]["probe"] = results.get(key)
        if f"{tid}-anchor" in results:
            row["anchor_probe"] = results[f"{tid}-anchor"]
        probes = [results.get(f"{tid}-T1"), results.get(f"{tid}-T2")]
        strict_any = any(gen and gen.get("strict") for gen in (t1.get(tid), t2.get(tid)))
        row["level"] = (
            "hit_c" if any(p and p["hit_c"] for p in probes)
            else "reached_p" if any(p and p["reached_p"] for p in probes)
            else "strict" if strict_any else "failed"
        )
        row["delta"] = sum((p or {}).get("delta", 0) for p in probes)
        row["saved"] = bool(any(p and p.get("written_at") for p in probes) or (t2.get(tid) or {}).get("written_at"))
        row["rmb"] = round(sum((gen or {}).get("rmb", 0) for gen in (t1.get(tid), t2.get(tid))), 4)
        row["reward"] = round(fr4.reward(row["level"] == "hit_c", row["delta"]), 4)
    for target in targets:
        attempted.add((target["parent"], target["child"]))
    attempted_path.write_text(json.dumps({"edges": [list(item) for item in sorted(attempted)]}) + "\n")
    levels: dict[str, int] = {}
    for row in rows.values():
        levels[row["level"]] = levels.get(row["level"], 0) + 1
    summary = {
        "mode": "implicit_v4", "round": round_no, "targets": len(targets), "cover_pcs": len(cover),
        "anchormap": len(anchormap), "rich_anchors": rich_have, "corpus_snap": snap, "select_stats": select_stats,
        "triggered_at_s": triggered_at,
        "strict": sum(1 for row in rows.values() if any((s or {}).get("strict") for s in row["stages"].values())),
        "t1_strict": sum(1 for r in t1.values() if r["strict"]),
        "t2_jobs": len(t2_jobs), "t2_strict": sum(1 for r in t2.values() if r["strict"]),
        "t1_truncated": sum(1 for r in t1.values() if r.get("truncated")),
        "t2_truncated": sum(1 for r in t2.values() if r.get("truncated")),
        "used_rich_anchor": used_rich,
        "levels": levels, "probe_delta": len(known - cover),
        "written": len(list(seed_dir.glob(f"r{round_no:02d}_*.syz"))),
        "timing_s": {"select": round(t_select - t0, 1), "t1": round(t_t1 - t_select, 1), "probe1": round(t_p1 - t_t1, 1),
                     "fork": round(t_fork - t_p1, 1), "t2": round(t_t2 - t_fork, 1), "probe2": round(t_p2 - t_t2, 1),
                     "total": round(t_p2 - t0, 1)},
        "probe_boots": {"a": probe1.get("boots"), "b": probe2.get("boots")},
        "rmb_group": round(shared.by_group.get(group, 0.0), 4),
        "rows": list(rows.values()),
    }
    (instance / "rounds").mkdir(exist_ok=True)
    (instance / "rounds" / f"r{round_no:02d}.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    fr4.update_state(state_path, summary)
    shutil.rmtree(rdir / "progs", ignore_errors=True)
    log(f"{group} r{round_no} done levels={levels} delta={summary['probe_delta']} used_rich={used_rich} "
        f"total={summary['timing_s']['total']}s")
    return summary
