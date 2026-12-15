#!/usr/bin/env python3
"""implicit_v5 closed-loop round: v3 static |U(c)| greedy, front-loaded, routed, double-probed.

Changes against online_closedloop_v3/closedloop.closedloop_round (which is imported, not modified):
  - selection is closedloop.select (static greedy, no bandit); one round of 80 targets right
    after corpus triage, no later rounds (PLAN).
  - strict is the exact test (a line starts with "strict ok"), from implicit_v4.
  - every probe batch runs in two independent probe VMs at the same time; a program's PCs
    are the intersection of both runs (stable PCs). Grades, reached_p/hit_c and ΔCov use the
    intersection, and a seed is written only for a stable ΔCov.
  - routing after the T1 probe (the T1 program if it was strict, else the short anchor):
      hit_c            -> done
      reached_p        -> T2-R1 (same prompt as v3)
      not reached      -> rich anchor usable (syz-manager-v5 /anchormap?mode=dual, <= 8 calls,
                          <= 1500 chars, enabled, no slow call): one more T1 from the rich
                          anchor, probed twice; hit_c -> done, reached_p -> T2-R1 from that
                          program, still not reached -> give up
                       -> no rich anchor: give up (short is not retried)
    The T2-R1 calls for the first reached_p set start while the rich T1 retries run.
  - mount_pass=True (off by default) lets syz_mount_image$ext4/$vfat/$msdos through, shows the
    model "<IMG_k>" instead of the image and restores it before compiling, and gives probe
    batches with a mount call 30 s per program (see mount_pass.py).
  - convert_v4=True (off by default) compiles model JSON with bin/json2syz_v4 (deterministic
    repair rules) and replaces hex buffers > 256 bytes by "<BLOB_k>" in the model-visible JSON
    (see convert_v4.py). Each generation records the rules that fired and whether json2syz_v2
    would have rejected the program (rescued); the round summary totals them with the
    strict / hit_c / ΔCov of the rescued programs.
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
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import probe as cl  # noqa: E402
import closed_loop_bandit as iv4  # noqa: E402  sets cl.strict = exact_strict in memory
import mount_pass as mp  # noqa: E402
import convert as cv  # noqa: E402

bs = cl.bs
MANAGER_V5 = ROOT / "bin" / "syz-manager-v5"
PLAN = ((1, 0, 80),)  # (round, seconds after the first trigger, M)


def start_manager(instance: Path, cpus: list[int], qemu_max_s: int, boost: bool, allow_existing: bool = False,
                  preload_corpus: bool = False) -> subprocess.Popen:
    """bs.start_manager with syz-manager-v5 (dual anchormap; -boost when boost is set); always enrich mode."""
    work = instance / "workdir"
    exists = (work / "corpus.db").is_file()
    if preload_corpus and not exists:
        raise RuntimeError(f"{instance} is missing the preloaded corpus.db")
    if exists and not allow_existing and not preload_corpus:
        raise RuntimeError(f"{instance.name} already has corpus.db; cold start requires an empty workdir")
    cmd = [str(MANAGER_V5), "-config", str(instance / "manager.cfg"),
           "-enrich", str(work / "enrich_seeds"), "-enrich_period", "60s", "-enrich_delay", "0"]
    if boost:
        cmd.append("-boost")
    log = open(instance / "manager.log", "w")
    env = {**os.environ, "QEMU_CPUS": ",".join(str(cpu) for cpu in cpus), "QEMU_MAX_S": str(qemu_max_s)}
    return subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env, start_new_session=True)


def double_probe(instance: Path, cpus: list[int], tag: str, batch: list[tuple[str, str]], known: set[int], log,
                 per_prog_s: int = 15) -> tuple[dict, dict]:
    """Run batch in two probe VMs in parallel. Returns ({name: (stable_pcs, rc, crashed, n1, n2)}, boots)."""
    runs: list[dict] = [{}, {}]
    boots: list[dict] = [{}, {}]

    def one(index: int) -> None:
        def on_result(name: str, pcs: set[int], rc: int, crashed: bool) -> None:
            runs[index][name] = (cl.align(pcs, known), rc, crashed)
        boots[index] = cl.Probe(instance, cpus, f"{tag}{index + 1}", log).run(batch, on_result, per_prog_s=per_prog_s)

    threads = [threading.Thread(target=one, args=(index,)) for index in (0, 1)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    out = {}
    for name, _text in batch:
        a = runs[0].get(name) or (set(), -1, True)
        b = runs[1].get(name) or (set(), -1, True)
        rc = a[1] if a[1] != 0 else b[1]
        out[name] = (a[0] & b[0], rc, a[2] or b[2], len(a[0]), len(b[0]))
    return out, {"run1": boots[0].get("boots"), "run2": boots[1].get("boots")}


def _seed_blocked(syz: str) -> bool:
    """Programs that hang the guest: ublk setup, or seccomp installed with NEW_LISTENER."""
    return "ublk" in syz or "SECCOMP_FILTER_FLAG_NEW_LISTENER" in syz


def closedloop_round(instance: Path, cpus: list[int], nodes: dict, shared: cl.SharedBudget, limit: int, round_no: int,
                     triggered_at: float | None = None, log=print, mount_pass: bool = False,
                     convert_v4: bool = False, t1_only: bool = False, drop_blocked: bool = False) -> dict:
    t0 = time.time()
    if mount_pass:
        mp.install()
    if convert_v4:
        cv.install()
    group = instance.parent.name
    base = f"http://{json.loads((instance / 'manager.cfg').read_text())['http']}"
    cover = bs.pcs_of(bs.http_get(base + "/rawcover"))
    dual = json.loads(bs.http_get(base + "/anchormap?mode=dual", timeout=300))
    anchormap = {key: entry["short"] for key, entry in dual.items()}
    enabled = bs.runtime_enabled(instance)
    rdir = instance / f"round_{round_no:02d}"
    snap = bs.snapshot_corpus(instance / "workdir", rdir)
    programs = bs.live_programs(rdir, anchormap)
    attempted_path = instance / "attempted.json"
    attempted: set[tuple[int, int]] = set()
    if attempted_path.is_file():
        attempted = {tuple(item) for item in json.loads(attempted_path.read_text()).get("edges") or []}
    with mp.scope(mount_pass):
        targets, select_stats = cl.select(nodes, anchormap, cover, attempted, limit, enabled)
    t_select = time.time()
    rich_have = sum(1 for entry in dual.values() if entry.get("rich"))
    log(f"{group} r{round_no} selected {len(targets)} in {t_select - t0:.0f}s dual={len(dual)} rich={rich_have} stats={select_stats}")
    syz_dep, call_dep = bs.load_deps()
    seed_dir = instance / "workdir" / "enrich_seeds"
    gen_dir = rdir / "gen"
    gen_dir.mkdir(parents=True, exist_ok=True)
    probe_dir = rdir / "probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    known = set(cover)
    known_lock = threading.Lock()
    # Defaults keep the historical writer. drop_blocked is the t1_notimeout arm only.
    filter_stats = {"timeout": 0, "blocked": 0, "written": 0}
    enabled_path = rdir / "enabled_calls.json"
    enabled_path.write_text(json.dumps(sorted(enabled)) + "\n")

    def prepare(target: dict, anchor: str, start: tuple[int, int] = (0, 0)) -> tuple[str, str, str, dict, dict]:
        proc = subprocess.run([str(bs.SYZ2JSON)], input=anchor.encode(), capture_output=True)
        anchor_json = proc.stdout.decode(errors="replace") if proc.returncode == 0 else "[]"
        images: dict[int, str] = {}
        blobs: dict[int, str] = {}
        if mount_pass:
            anchor_json, images = mp.mask_json(anchor_json, start[0])
        if convert_v4:
            anchor_json, blobs = cv.mask_json(anchor_json, start[1])
        anchor_json = anchor_json[:6000]
        examples = bs.shortest_examples(target["variant"], programs, syz_dep, call_dep)
        if mount_pass:
            examples = [mp.mask_syz_text(text) for text in examples]
        if convert_v4:
            examples = [cv.mask_syz_text(text) for text in examples]
        schema = cl.schema_for(bs.prog_calls(anchor) + [target["variant"]])
        prompt = cl.t1_prompt({**target, "anchor": anchor}, anchor_json, examples, schema)
        prompt += (mp.NOTE if images else "") + (cv.NOTE if blobs else "")
        return anchor_json, schema, prompt, images, blobs

    prepared = []
    for index, target in enumerate(targets):
        tid = f"t{index:03d}"
        anchor_json, schema, prompt, images, blobs = prepare(target, target["anchor"])
        (gen_dir / f"{tid}.prompt.txt").write_text(prompt)
        rich, rich_reason = (mp.rich_for if mount_pass else iv4.rich_for)(dual, target["parent"], enabled)
        prepared.append({"id": tid, "target": target, "anchor_json": anchor_json, "schema": schema, "prompt": prompt,
                         "rich": rich, "rich_reason": rich_reason, "images": images, "blobs": blobs})
    by_id = {item["id"]: item for item in prepared}
    rows = {item["id"]: {
        "id": item["id"], "function": item["target"]["function"], "subsystem": item["target"]["subsystem"],
        "parent": f"{item['target']['parent']:#x}", "child": f"{item['target']['child']:#x}",
        "u_size": item["target"]["u_size"], "u_pcs": item["target"]["u_pcs"], "phase": item["target"]["phase"],
        "marginal": item["target"]["marginal"], "variant": item["target"]["variant"],
        "rich_available": item["rich_reason"], "route": "", "stages": {},
        "mount": mp.has_mount(item["target"]["anchor"]), "images_masked": len(item["images"]),
        "blobs_masked": len(item["blobs"]),
    } for item in prepared}
    t1_budget = cl.GroupBudget(shared, group, "T1")
    t2_budget = cl.GroupBudget(shared, group, "T2-R1")
    results: dict[str, dict] = {}

    def record(stage: str, outcome: dict, write_on_delta: bool) -> None:
        for name, (got, rc, crashed, n1, n2) in outcome.items():
            item = by_id[name.split("-")[0]]
            with known_lock:
                delta = got - known
                if delta:
                    known.update(delta)
            reached_p = item["target"]["parent"] in got
            hit = item["target"]["child"] in got
            grade = "FAIL_V2" if crashed or rc != 0 else "PASS_V3" if hit else "empty" if not got else "FAIL_V3"
            (probe_dir / f"{name}.pcs").write_text("".join(f"{pc:#x}\n" for pc in sorted(got)))
            written = None
            syz_path = probe_dir / f"{name}.syz"
            syz = syz_path.read_text() if syz_path.is_file() else ""
            filtered = ""
            if drop_blocked and syz and not name.endswith("-anchor"):
                if crashed or rc != 0:
                    filtered = "timeout"
                elif _seed_blocked(syz):
                    filtered = "blocked"
            if write_on_delta and delta and syz and not name.endswith("-anchor") and not filtered:
                bs.atomic_write(seed_dir / f"r{round_no:02d}_{name}.syz", syz)
                written = round(time.time(), 1)
                filter_stats["written"] += 1
            elif filtered:
                filter_stats[filtered] += 1
            results[name] = {"stage": stage, "grade": grade, "rc": rc, "crashed": crashed, "pcs": len(got),
                             "pcs_run1": n1, "pcs_run2": n2, "delta": len(delta), "reached_p": reached_p, "hit_c": hit,
                             "written_at": written, "filtered": filtered}
            log(f"{group} r{round_no} probe {name} {grade} p={reached_p} c={hit} d={len(delta)} stable={len(got)}/{n1}/{n2} rc={rc}")

    def probe_s(batch: list[tuple[str, str]]) -> int:
        return mp.MOUNT_PROBE_S if mount_pass and any(mp.has_mount(text) for _name, text in batch) else 15

    def convert_cfg(item: dict) -> dict | None:
        return {"enabled_path": enabled_path, "blobs": item["blobs"]} if convert_v4 else None

    def generate_one(item: dict, budget, stage: str, prompt: str, thinking: str, tokens: int, dump: Path) -> dict:
        # pool thread: allow mounts / restore images in cl.strict, json2syz_v4 + blobs in bs.compile_json
        with mp.scope(mount_pass, item["images"]), cv.scope(convert_cfg(item)):
            out = cl.generate(budget, stage, prompt, thinking, tokens, item.get("rich_json") or item["anchor_json"],
                              item.get("rich_schema") or item["schema"], enabled, dump)
            if convert_v4:
                out["j2s"] = cv.last()
        return out

    def t1_job(item: dict, prompt: str, stage: str, suffix: str) -> dict:
        return generate_one(item, t1_budget, stage, prompt, "disabled", cl.T1_TOKENS, gen_dir / f"{item['id']}.{suffix}.json")

    with ThreadPoolExecutor(max_workers=cl.WORKERS) as pool:
        t1 = dict(zip([item["id"] for item in prepared],
                      pool.map(lambda item: t1_job(item, item["prompt"], "T1", "T1"), prepared)))
    t_t1 = time.time()
    log(f"{group} r{round_no} T1 strict {sum(1 for r in t1.values() if r['strict'])}/{len(t1)} in {t_t1 - t_select:.0f}s rmb={shared.rmb:.3f}")

    batch = []
    for tid, out in t1.items():
        name, text = (f"{tid}-T1", out["syz"]) if out["strict"] else (f"{tid}-anchor", by_id[tid]["target"]["anchor"])
        (probe_dir / f"{name}.syz").write_text(text)
        batch.append((name, text))
    outcome, boots_a = double_probe(instance, cpus, f"r{round_no:02d}_a", batch, set(cover), log, probe_s(batch))
    record("T1", outcome, True)
    t_p1 = time.time()
    log(f"{group} r{round_no} probe1 {len(batch)} progs x2 in {t_p1 - t_t1:.0f}s")

    if t1_only:
        t2, t1r = {}, {}
        boots_r, boots_b = {}, {}
        t_route = t_rich = t_t2 = t_p2 = time.time()
        for item in prepared:
            tid = item["id"]
            name = f"{tid}-T1" if t1[tid]["strict"] else f"{tid}-anchor"
            res = results[name]
            if res["hit_c"]:
                rows[tid]["route"] = "t1_hit" if name.endswith("T1") else "anchor_hit"
            elif res["reached_p"]:
                rows[tid]["route"] = "t1_reached"
            else:
                rows[tid]["route"] = "t1_only"
        log(f"{group} r{round_no} t1_only routes "
            f"hit={sum(1 for r in rows.values() if r['route'] in ('t1_hit', 'anchor_hit'))} "
            f"reached={sum(1 for r in rows.values() if r['route'] == 't1_reached')} "
            f"filtered={filter_stats}")
    cache: dict = {}
    cache_lock = threading.Lock()

    def t2_prompt(item: dict, name: str, base_prompt: str, previous: str) -> str:
        res = results[name]
        fork = {}
        if res["grade"] == "FAIL_V3":
            got = {int(line, 16) for line in (probe_dir / f"{name}.pcs").read_text().split() if line}
            try:
                with cache_lock:
                    fork = cl.fork_of(nodes, item["target"]["child"], got, cache)
            except Exception as exc:  # noqa: BLE001
                fork = {"status": "attribution_error", "error": str(exc)[:200]}
        rows[item["id"]]["fork"] = {k: v for k, v in fork.items() if k != "writers"}
        rows[item["id"]]["fork_writers"] = len(fork.get("writers") or [])
        prompt = base_prompt + "\n" + cl.feedback_text(fork, previous) + cl.THINK_LIMIT
        (gen_dir / f"{item['id']}.T2.prompt.txt").write_text(prompt)
        return prompt

    def run_t2(item: dict, prompt: str) -> dict:
        out = generate_one(item, t2_budget, "T2-R1", prompt, "enabled", cl.T2_TOKENS, gen_dir / f"{item['id']}.T2.json")
        if out["strict"]:
            name = f"{item['id']}-T2"
            (probe_dir / f"{name}.syz").write_text(out["syz"])
            if not (drop_blocked and _seed_blocked(out["syz"])):
                bs.atomic_write(seed_dir / f"r{round_no:02d}_{name}.syz", out["syz"])
                out["written_at"] = round(time.time(), 1)
            else:
                filter_stats["blocked"] += 1
                out["filtered"] = "blocked"
        return out

    if not t1_only:
        t2_futures = {}
        rich_items = []
        pool = ThreadPoolExecutor(max_workers=cl.WORKERS)
        for item in prepared:
            tid = item["id"]
            name = f"{tid}-T1" if t1[tid]["strict"] else f"{tid}-anchor"
            res = results[name]
            if res["hit_c"]:
                rows[tid]["route"] = "t1_hit" if name.endswith("T1") else "anchor_hit"
            elif res["reached_p"]:
                rows[tid]["route"] = "t2"
                previous = t1[tid]["json"] if t1[tid]["strict"] else item["anchor_json"]
                t2_futures[tid] = pool.submit(run_t2, item, t2_prompt(item, name, item["prompt"], previous))
            elif item["rich"]:
                rows[tid]["route"] = "rich_retry"
                rich_items.append(item)
            else:
                rows[tid]["route"] = "give_up_no_rich"
        t_route = time.time()
        log(f"{group} r{round_no} route t2={len(t2_futures)} rich_retry={len(rich_items)} "
            f"give_up={sum(1 for r in rows.values() if r['route'] == 'give_up_no_rich')}")

        t1r = {}
        boots_r = {}
        if rich_items:
            for item in rich_items:
                item["rich_json"], item["rich_schema"], item["rich_prompt"], extra, extra_blobs = prepare(
                    item["target"], item["rich"], (len(item["images"]), len(item["blobs"])))
                item["images"].update(extra)
                item["blobs"].update(extra_blobs)
                (gen_dir / f"{item['id']}.T1R.prompt.txt").write_text(item["rich_prompt"])
            with ThreadPoolExecutor(max_workers=cl.WORKERS) as rich_pool:
                t1r = dict(zip([item["id"] for item in rich_items],
                               rich_pool.map(lambda item: t1_job(item, item["rich_prompt"], "T1-rich", "T1R"), rich_items)))
            batch = []
            for item in rich_items:
                out = t1r[item["id"]]
                if out["strict"]:
                    name = f"{item['id']}-T1R"
                    (probe_dir / f"{name}.syz").write_text(out["syz"])
                    batch.append((name, out["syz"]))
                else:
                    rows[item["id"]]["route"] = "rich_not_strict"
            if batch:
                outcome, boots_r = double_probe(instance, cpus, f"r{round_no:02d}_r", batch, set(cover), log, probe_s(batch))
                record("T1-rich", outcome, True)
            for item in rich_items:
                tid = item["id"]
                res = results.get(f"{tid}-T1R")
                if res is None:
                    continue
                if res["hit_c"]:
                    rows[tid]["route"] = "rich_hit"
                elif res["reached_p"]:
                    rows[tid]["route"] = "rich_t2"
                    t2_futures[tid] = pool.submit(run_t2, item, t2_prompt(item, f"{tid}-T1R", item["rich_prompt"], t1r[tid]["json"]))
                else:
                    rows[tid]["route"] = "rich_give_up"
        t_rich = time.time()
        t2 = {tid: future.result() for tid, future in t2_futures.items()}
        pool.shutdown(wait=True)
        t_t2 = time.time()
        log(f"{group} r{round_no} T2-R1 strict {sum(1 for r in t2.values() if r['strict'])}/{len(t2)} "
            f"rich_retry={len(rich_items)} in {t_t2 - t_route:.0f}s rmb={shared.rmb:.3f}")
        batch = [(f"{tid}-T2", out["syz"]) for tid, out in t2.items() if out["strict"]]
        boots_b = {}
        if batch:
            outcome, boots_b = double_probe(instance, cpus, f"r{round_no:02d}_b", batch, set(cover), log, probe_s(batch))
            record("T2-R1", outcome, False)
        t_p2 = time.time()

    for tid, row in rows.items():
        for stage, gen, key in (("T1", t1.get(tid), "T1"), ("T1-rich", t1r.get(tid), "T1R"), ("T2-R1", t2.get(tid), "T2")):
            if gen is None:
                continue
            row["stages"][stage] = {k: v for k, v in gen.items() if k not in {"syz", "json"}}
            row["stages"][stage]["probe"] = results.get(f"{tid}-{key}")
            if row["images_masked"]:
                row["stages"][stage]["placeholder_in_output"] = "<IMG_" in (gen.get("json") or "")
                row["stages"][stage]["mount_in_syz"] = mp.has_mount(gen.get("syz") or "")
            if row["blobs_masked"]:
                row["stages"][stage]["blob_in_output"] = "<BLOB_" in (gen.get("json") or "")
        if f"{tid}-anchor" in results:
            row["anchor_probe"] = results[f"{tid}-anchor"]
        probes = [results.get(f"{tid}-{key}") for key in ("T1", "T1R", "T2")]
        strict_any = any(gen and gen.get("strict") for gen in (t1.get(tid), t1r.get(tid), t2.get(tid)))
        row["level"] = (
            "hit_c" if any(p and p["hit_c"] for p in probes)
            else "reached_p" if any(p and p["reached_p"] for p in probes)
            else "strict" if strict_any else "failed"
        )
        row["delta"] = sum((p or {}).get("delta", 0) for p in probes)
        row["saved"] = bool(any(p and p.get("written_at") for p in probes) or (t2.get(tid) or {}).get("written_at"))
        row["rmb"] = round(sum((gen or {}).get("rmb", 0) for gen in (t1.get(tid), t1r.get(tid), t2.get(tid))), 4)
    for target in targets:
        attempted.add((target["parent"], target["child"]))
    attempted_path.write_text(json.dumps({"edges": [list(item) for item in sorted(attempted)]}) + "\n")
    j2s = {"compiles": 0, "with_rules": 0, "rescued": 0, "rescued_strict": 0, "rescued_reached_p": 0,
           "rescued_hit_c": 0, "rescued_delta": 0, "rules": {}, "rescued_rules": {}}
    if convert_v4:
        for tid, row in rows.items():
            for stage, data in row["stages"].items():
                info = data.get("j2s") or {}
                if not info:
                    continue
                j2s["compiles"] += 1
                for rule in info.get("rules") or []:
                    j2s["rules"][rule] = j2s["rules"].get(rule, 0) + 1
                j2s["with_rules"] += bool(info.get("rules"))
                if info.get("rescued"):
                    j2s["rescued"] += 1
                    for rule in info.get("rules") or []:
                        j2s["rescued_rules"][rule] = j2s["rescued_rules"].get(rule, 0) + 1
                    probe = data.get("probe") or {}
                    j2s["rescued_strict"] += bool(data.get("strict"))
                    j2s["rescued_reached_p"] += bool(probe.get("reached_p"))
                    j2s["rescued_hit_c"] += bool(probe.get("hit_c"))
                    j2s["rescued_delta"] += int(probe.get("delta") or 0)
    levels: dict[str, int] = {}
    routes: dict[str, int] = {}
    for row in rows.values():
        levels[row["level"]] = levels.get(row["level"], 0) + 1
        routes[row["route"]] = routes.get(row["route"], 0) + 1
    summary = {
        "mode": "implicit_v5", "mount_pass": mount_pass, "convert_v4": convert_v4, "t1_only": t1_only,
        "drop_blocked": drop_blocked, "filtered": filter_stats, "json2syz_v4": j2s,
        "round": round_no, "targets": len(targets), "cover_pcs": len(cover),
        "mount_targets": sum(1 for row in rows.values() if row["mount"]),
        "anchormap": len(anchormap), "rich_anchors": rich_have, "corpus_snap": snap, "select_stats": select_stats,
        "triggered_at_s": triggered_at,
        "strict": sum(1 for row in rows.values() if any((s or {}).get("strict") for s in row["stages"].values())),
        "t1_strict": sum(1 for r in t1.values() if r["strict"]),
        "t1_rich_jobs": len(t1r), "t1_rich_strict": sum(1 for r in t1r.values() if r["strict"]),
        "t2_jobs": len(t2), "t2_strict": sum(1 for r in t2.values() if r["strict"]),
        "t1_truncated": sum(1 for r in t1.values() if r.get("truncated")),
        "t2_truncated": sum(1 for r in t2.values() if r.get("truncated")),
        "routes": routes, "levels": levels, "probe_delta": len(known - cover),
        "written": len(list(seed_dir.glob(f"r{round_no:02d}_*.syz"))),
        "timing_s": {"select": round(t_select - t0, 1), "t1": round(t_t1 - t_select, 1), "probe1": round(t_p1 - t_t1, 1),
                     "route": round(t_route - t_p1, 1), "rich": round(t_rich - t_route, 1), "t2_wait": round(t_t2 - t_rich, 1),
                     "probe2": round(t_p2 - t_t2, 1), "total": round(t_p2 - t0, 1)},
        "probe_boots": {"a": boots_a, "r": boots_r, "b": boots_b},
        "rmb_group": round(shared.by_group.get(group, 0.0), 4),
        "rows": list(rows.values()),
    }
    (instance / "rounds").mkdir(exist_ok=True)
    (instance / "rounds" / f"r{round_no:02d}.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    shutil.rmtree(rdir / "progs", ignore_errors=True)
    log(f"{group} r{round_no} done levels={levels} routes={routes} delta={summary['probe_delta']} total={summary['timing_s']['total']}s")
    return summary
