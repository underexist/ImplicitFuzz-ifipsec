#!/usr/bin/env python3
"""8-core 4h plateau wave v2: any subset of native, implicit_closedloop, syzgpt_faithful.

Copied from run_wave.py (left unchanged, Wave 1 runs it). Differences:
  - closedloop.strict is replaced in memory by an exact check: a grade passes only if a
    line starts with "strict ok" (the old substring test also accepted "nonstrict ok").
  - syzgpt_full is replaced by syzgpt_faithful (3-layer deps, shot=3 with DEF_PROGS,
    original prompts, P=10 regeneration, syz-repair, then at most 2 LLM repairs).
  - implicit_v4 is a fourth arm (dual anchors + light bandit, 50/20/20 plan over 4h) run by
    syz-manager-v4; it does not touch implicit_closedloop.
  - implicit_v5 / implicit_v5_boost (online_closedloop_v5): v3 static greedy, one 80-target
    round after triage, T1 probe routing (reached_p -> T2-R1, not reached -> one rich-anchor T1
    or give up), double probe VM with stable-PC intersection; syz-manager-v5, the boost arm
    adds -boost (LLM-seeded corpus items get 25% of mutation picks, linear decay over 45 min).
    The v5 arms of one wave fire round 1 together: each waits for its own triage, then for
    every other v5 arm in the wave (V5_READY), so injection time is the same for all of them.
  - --groups picks the arms, e.g. only syzgpt_faithful to re-run that single arm.
  - --pin-workers pins each LLM worker thread (and the syz-repair / syz-describe processes it
    spawns) to its instance cores. Off by default, which matches Wave 1.
One wave = one replica per group. The API cap stops model calls only.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import itertools
import json
import os
import pickle
import shutil
import socket
import statistics
import threading
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import probe as cl
import closed_loop_bandit as iv4
import strict as strict_check
import syzgpt as sf
import closed_loop as iv5

bs = cl.bs


def exact_strict(raw: str, enabled: set[str]) -> tuple[bool, str, str]:
    """closedloop.strict with the exact strict test; everything else unchanged."""
    if not raw:
        return False, "", "no json array"
    ok, syz, _coerced, _rules, err = bs.compile_json(raw)
    if not ok:
        return False, "", err
    grade, err, bad, slow = bs.screen_program(syz, enabled)
    if strict_check.is_strict(grade) and not bad and not slow:
        return True, syz, ""
    return False, "", err or grade


cl.strict = exact_strict  # in memory only; closedloop.py on disk is not modified
HERE = Path(__file__).resolve().parent
PHASE5 = cl.PHASE5
CORPUS = PHASE5 / "e2e_fuzz" / "native" / "workdir" / "corpus.db"
CORPUS_SHA = "1d80bc905148d8b2ceeb375ad2ddba2c4ea3db7f4f432da5c85f9a9e425054a5"
CORPUS_BYTES = 2498185
BASELINE = PHASE5 / "e2e_fuzz" / "native" / "covers" / "h12.txt"
BASELINE_N = 78942
DURATION = 4 * 3600
SAMPLE_PERIOD = 300
COVER_PERIOD = 1800
API_CAP = 45.0
QEMU_MAX_S = 18000
ALL_GROUPS = ("native", "syzgpt_faithful", "implicit_closedloop", "implicit_v4", "implicit_v5", "implicit_v5_boost",
              "implicit_v5_2x80", "implicit_v5_2x80_ext4")
GROUPS = ALL_GROUPS  # narrowed by --groups in main()
# Preferred placement; pick_cores falls back to any idle 8-core block on one NUMA node.
LAYOUT = {"implicit_closedloop": (1, list(range(16, 24))), "syzgpt_faithful": (1, list(range(24, 32))),
          "implicit_v4": (1, None), "native": (0, None),
          "implicit_v5": (1, list(range(16, 24))), "implicit_v5_boost": (1, list(range(24, 32))),
          "implicit_v5_2x80": (1, list(range(16, 24))), "implicit_v5_2x80_ext4": (1, list(range(24, 32)))}
IMPLICIT_GROUPS = ("implicit_closedloop", "implicit_v4", "implicit_v5", "implicit_v5_boost", "implicit_v5_2x80", "implicit_v5_2x80_ext4")
V5_GROUPS = ("implicit_v5", "implicit_v5_boost", "implicit_v5_2x80", "implicit_v5_2x80_ext4")
# Per-arm options for implicit_v5.closedloop_round; arms not listed use iv5.PLAN and the defaults.
# 2x80: round 1 (80 targets) at the synchronized trigger, round 2 (80 more) 1.5 h later.
V5_OPTS = {
    "implicit_v5_2x80": {"plan": ((1, 0, 80), (2, 5400, 80)), "mount_pass": False, "convert_v4": True},
    "implicit_v5_2x80_ext4": {"plan": ((1, 0, 80), (2, 5400, 80)), "mount_pass": True, "convert_v4": True},
}
V5_READY: dict[str, threading.Event] = {}  # filled in main() with one event per v5 arm in this wave
HOST_RESERVE = 6  # physical cores left for yuec and the host, as in Wave 1
PORT_BASE = 18820
IMP_PLAN = ((1, None, 65), (2, 5400, 25))
SYZ_M = sf.MAX_GEN
SYZ_PERIOD = 3600
VM_COUNT = 4
VM_CPU = 2
VM_MEM = 4096


def log(text: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {text}", flush=True)


def port_free(port: int) -> bool:
    probe = socket.socket()
    try:
        probe.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        probe.close()


def pick_cores(group: str, free: set[int], taken: set[int]) -> tuple[int, list[int]]:
    node, cores = LAYOUT[group]
    if cores is not None and all(core in free and core not in taken for core in cores):
        return node, cores
    for want in (node, 1 - node):
        pool = [core for core in sorted(free) if (core <= 15) == (want == 0) and core not in taken]
        if len(pool) >= 8:
            return want, pool[:8]
    raise SystemExit(f"{group}: no NUMA node has 8 idle physical cores with idle siblings; free={sorted(free)} taken={sorted(taken)}")


def assign(run_dir: Path, wave: int) -> list[dict]:
    if 8 * len(GROUPS) > 32 - HOST_RESERVE:
        raise SystemExit(f"{len(GROUPS)} arms need {8 * len(GROUPS)} cores; at most {32 - HOST_RESERVE} may be used "
                         f"({HOST_RESERVE} stay with yuec and the host). Run at most 3 arms per wave.")
    free = set(bs.free_cores())
    rows = []
    taken: set[int] = set()
    port = PORT_BASE + wave * 10
    order = sorted(GROUPS, key=lambda g: LAYOUT[g][1] is None)  # fixed blocks first, native fills NUMA0
    for group in order:
        node, cores = pick_cores(group, free, taken)
        if any((core <= 15) != (node == 0) for core in cores):
            raise SystemExit(f"{group}: cores {cores} cross NUMA nodes")
        taken |= set(cores)
        while not port_free(port):
            port += 1
        rows.append({"group": group, "rep": wave, "numa": node, "cpus": cores, "siblings": [core + 32 for core in cores],
                     "port": port, "seed": 20261210 + wave, "path": run_dir / group / f"rep{wave}"})
        port += 1
    rows.sort(key=lambda row: GROUPS.index(row["group"]))
    payload = [{**row, "path": str(row["path"])} for row in rows]
    payload_free = {"free_physical": sorted(free), "reserved_for_host": sorted(set(range(32)) - taken)}
    (run_dir / "assignment.json").write_text(json.dumps({"instances": payload, **payload_free}, indent=2) + "\n")
    return rows


def write_cfg(instance: Path, port: int, cpus: list[int]) -> None:
    bs.write_cfg(instance, port, cpus)
    path = instance / "manager.cfg"
    cfg = json.loads(path.read_text())
    cfg["procs"] = 2
    cfg["reproduce"] = False
    cfg["sandbox"] = "none"
    cfg["vm"].update({"count": VM_COUNT, "cpu": VM_CPU, "mem": VM_MEM, "qemu": str(HERE / "qemu-pin.sh"),
                      "cmdline": "nokaslr", "snapshot": True})
    path.write_text(json.dumps(cfg, indent=1) + "\n")


def preload(spec: dict) -> None:
    work = spec["path"] / "workdir"
    work.mkdir(parents=True, exist_ok=True)
    dest = work / "corpus.db"
    shutil.copy2(CORPUS, dest)
    if dest.stat().st_size != CORPUS_BYTES or hashlib.sha256(dest.read_bytes()).hexdigest() != CORPUS_SHA:
        raise SystemExit(f"corpus copy mismatch: {dest}")


def triage_ready(instance: Path) -> bool:
    try:
        cfg = json.loads((instance / "manager.cfg").read_text())
        stats = json.loads(bs.http_get(f"http://{cfg['http']}/enrichstats", timeout=10))
    except Exception:  # noqa: BLE001
        return False
    if int(stats.get("candidates_remaining", 1)) != 0:
        return False
    return (bs.latest_stats(instance / "manager.log").get("exec_total") or 0) > 1000


def wait_until(started: float, spec: dict, when: float | None) -> float | None:
    while True:
        elapsed = time.time() - started
        if elapsed >= DURATION - 120:
            return None
        if when is None:
            if triage_ready(spec["path"]):
                return elapsed
        elif elapsed >= when:
            return elapsed
        time.sleep(5)


def pin(spec: dict, enabled: bool) -> None:
    if enabled:
        os.sched_setaffinity(0, set(spec["cpus"]))  # 0 = calling thread; children inherit it


def implicit_worker(spec: dict, nodes: dict, shared: cl.SharedBudget, started: float, pinned: bool = False) -> None:
    pin(spec, pinned)
    for number, when, limit in IMP_PLAN:
        at = wait_until(started, spec, when)
        if at is None:
            log(f"missed implicit round {number}")
            return
        if shared.blocked():
            log(f"api cap {shared.rmb:.2f}, skip implicit round {number}")
            return
        log(f"trigger implicit_closedloop round {number} t={at:.0f} M={limit}")
        try:
            cl.closedloop_round(spec["path"], spec["cpus"], nodes, shared, limit, number, round(at, 1), log)
        except Exception:  # noqa: BLE001
            log(f"implicit round {number} error\n{traceback.format_exc()}")


def implicit_v4_worker(spec: dict, nodes: dict, shared: cl.SharedBudget, started: float, pinned: bool = False) -> None:
    pin(spec, pinned)
    first = None
    for number, offset, limit in iv4.PLAN:
        when = (None if offset == 0 else (first if first is not None else 0) + offset)
        at = wait_until(started, spec, when)
        if at is None:
            log(f"missed implicit_v4 round {number}")
            return
        if first is None:
            first = at
        if shared.blocked():
            log(f"api cap {shared.rmb:.2f}, skip implicit_v4 round {number}")
            return
        log(f"trigger implicit_v4 round {number} t={at:.0f} M={limit}")
        try:
            iv4.closedloop_round(spec["path"], spec["cpus"], nodes, shared, limit, number, round(at, 1), log)
        except Exception:  # noqa: BLE001
            log(f"implicit_v4 round {number} error\n{traceback.format_exc()}")


def implicit_v5_worker(spec: dict, nodes: dict, shared: cl.SharedBudget, started: float, pinned: bool = False) -> None:
    pin(spec, pinned)
    first = None
    opts = V5_OPTS.get(spec["group"], {})
    for number, offset, limit in opts.get("plan", iv5.PLAN):
        when = (None if offset == 0 else (first if first is not None else 0) + offset)
        at = wait_until(started, spec, when)
        if at is None:
            log(f"missed {spec['group']} round {number}")
            return
        if first is None:
            V5_READY[spec["group"]].set()
            log(f"{spec['group']} triage ready t={at:.0f}, waiting for {[g for g, e in V5_READY.items() if not e.is_set()]}")
            while not all(event.is_set() for event in V5_READY.values()):
                if time.time() - started >= DURATION - 120:
                    log(f"missed {spec['group']} round {number} waiting for the other v5 arms")
                    return
                time.sleep(1)
            own = at
            at = time.time() - started
            (spec["path"] / "trigger.json").write_text(json.dumps({"own_triage_s": round(own, 1), "trigger_s": round(at, 1)}) + "\n")
            first = at
        if shared.blocked():
            log(f"api cap {shared.rmb:.2f}, skip {spec['group']} round {number}")
            return
        log(f"trigger {spec['group']} round {number} t={at:.0f} M={limit}")
        try:
            iv5.closedloop_round(spec["path"], spec["cpus"], nodes, shared, limit, number, round(at, 1), log,
                                 mount_pass=opts.get("mount_pass", False), convert_v4=opts.get("convert_v4", False))
        except Exception:  # noqa: BLE001
            log(f"{spec['group']} round {number} error\n{traceback.format_exc()}")


def start_group(spec: dict, allow_existing: bool = False):
    group = spec["group"]
    preload_corpus = not allow_existing
    if group == "implicit_v4":
        return iv4.start_manager(spec["path"], spec["cpus"], QEMU_MAX_S, allow_existing=allow_existing, preload_corpus=preload_corpus)
    if group in V5_GROUPS:
        return iv5.start_manager(spec["path"], spec["cpus"], QEMU_MAX_S, group == "implicit_v5_boost",
                                 allow_existing=allow_existing, preload_corpus=preload_corpus)
    return bs.start_manager(spec["path"], group, spec["cpus"], QEMU_MAX_S, allow_existing=allow_existing, preload_corpus=preload_corpus)


def boost_sample(spec: dict, mark: int) -> None:
    cfg = json.loads((spec["path"] / "manager.cfg").read_text())
    stats = json.loads(bs.http_get(f"http://{cfg['http']}/booststats", timeout=10))
    with (spec["path"] / "boost_samples.jsonl").open("a") as handle:
        handle.write(json.dumps({"t": mark, **stats}) + "\n")


def syzgpt_worker(spec: dict, shared: cl.SharedBudget, started: float, pinned: bool = False) -> None:
    pin(spec, pinned)
    first = wait_until(started, spec, None)
    if first is None:
        log("missed syzgpt first round")
        return
    number = 1
    when = first
    while when is not None:
        if shared.blocked():
            log(f"api cap {shared.rmb:.2f}, skip syzgpt round {number}")
            return
        log(f"trigger syzgpt_faithful round {number} t={when:.0f} M={SYZ_M}")
        try:
            out = sf.round_(spec["path"], cl.GroupBudget(shared, "syzgpt_faithful", "syzgpt_faithful"), number,
                            spec["seed"] * 100 + number, round(when, 1), max_gen=SYZ_M, snapshot=bs.snapshot_corpus)
            log(f"syzgpt_faithful round {number} levels={out.get('levels')} nonstrict_ok={out.get('nonstrict_ok')} "
                f"strict_ok={out.get('strict_ok')} "
                f"saved={out.get('saved')} rmb={shared.rmb:.3f}")
        except Exception:  # noqa: BLE001
            log(f"syzgpt round {number} error\n{traceback.format_exc()}")
        number += 1
        when = wait_until(started, spec, first + SYZ_PERIOD * (number - 1))


def crash_count(instance: Path) -> int:
    crashes = instance / "workdir" / "crashes"
    return sum(1 for path in crashes.iterdir() if path.is_dir()) if crashes.is_dir() else 0


def load_series(instance: Path) -> list[tuple[int, int, int]]:
    path = instance / "samples.csv"
    rows = []
    if path.is_file():
        for row in csv.DictReader(path.open()):
            try:
                rows.append((int(row["t"]), int(row["raw_pcs"] or 0), int(float(row["exec_total"] or 0))))
            except ValueError:
                continue
    return rows


def auc(series) -> float:
    return sum((a[1] + b[1]) / 2 * (b[0] - a[0]) / 3600 for a, b in zip(series, series[1:]) if a[1] and b[1])


def interp(series, execs: int) -> int | None:
    points = [(exe, pcs) for _t, pcs, exe in series if exe and pcs]
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        if x0 <= execs <= x1 and x1 != x0:
            return int(y0 + (execs - x0) / (x1 - x0) * (y1 - y0))
    return None


def ms(values) -> str:
    if not values:
        return "—"
    if len(values) == 1:
        return f"{values[0]:.0f}"
    return f"{statistics.mean(values):.0f} ± {statistics.pstdev(values):.0f}"


def final_cover(instance: Path) -> set[int]:
    path = instance / "covers" / "t14400.txt"
    if not path.is_file():
        found = sorted((instance / "covers").glob("t*.txt"), key=lambda p: int(p.stem[1:]))
        path = found[-1] if found else None
    return bs.pcs_of(path.read_bytes()) if path and path.is_file() else set()


def write_review(wave_dirs: list[Path], out: Path) -> None:
    baseline = bs.pcs_of(BASELINE.read_bytes())
    specs = []
    ledger_rmb: dict[str, float] = {}
    for wave_dir in wave_dirs:
        data = json.loads((wave_dir / "assignment.json").read_text())
        for row in data["instances"]:
            specs.append({**row, "path": Path(row["path"]), "wave": wave_dir.name})
        ledger = wave_dir / "api_ledger.jsonl"
        if ledger.is_file():
            for line in ledger.read_text().splitlines():
                item = json.loads(line)
                ledger_rmb[item["group"]] = ledger_rmb.get(item["group"], 0.0) + item["rmb"]
    present = tuple(group for group in ALL_GROUPS if any(spec["group"] == group for spec in specs))
    grouped = {group: [spec for spec in specs if spec["group"] == group] for group in ALL_GROUPS}
    GROUPS = present  # noqa: N806 - review only the arms these waves ran
    lines = [f"# 8 核平台期续跑 4 小时（{'、'.join(GROUPS)}）", ""]
    lines.append(f"波次 {[d.name for d in wave_dirs]}。每组每波 1 实例：4 台 VM × 2 vCPU，procs=2，8 个同 NUMA 物理核。"
                 f"起点为 12h corpus.db 副本（{CORPUS_BYTES} 字节，sha256 {CORPUS_SHA[:12]}…），基线 {BASELINE_N} PC。"
                 "strict 判定为精确匹配（行首 strict ok）。本文只比较这些 8 核实例，不引用历史 2 核数据。")
    lines.append("")
    lines.append("## 墙钟覆盖（rawcover PC）")
    lines += ["", "| 小时 | " + " | ".join(GROUPS) + " |", "| --- |" + " --- |" * len(GROUPS)]
    for hour in range(5):
        cells = []
        for group in GROUPS:
            values = []
            for spec in grouped[group]:
                near = [pcs for t, pcs, _e in load_series(spec["path"]) if abs(t - hour * 3600) <= SAMPLE_PERIOD and pcs]
                if near:
                    values.append(near[-1])
            cells.append(ms(values))
        lines.append(f"| {hour} | " + " | ".join(cells) + " |")
    lines += ["", "## 相对 12h 基线的集合净增与 AUC", ""]
    finals: dict[str, list[set[int]]] = {}
    for group in GROUPS:
        sets = [final_cover(spec["path"]) for spec in grouped[group]]
        finals[group] = sets
        gains = [len(pcs - baseline) for pcs in sets]
        areas = [round(auc(load_series(spec["path"])), 1) for spec in grouped[group]]
        lines.append(f"- {group}: 净增 {ms(gains)}（{gains}），AUC {ms(areas)} PC·小时（{areas}）")
    lines += ["", "## 等执行次数", ""]
    totals = [load_series(spec["path"])[-1][2] for spec in specs if load_series(spec["path"])]
    lines += ["| exec | " + " | ".join(GROUPS) + " |", "| --- |" + " --- |" * len(GROUPS)]
    checkpoints = sorted({c for c in (100000, 250000, 500000, 1000000) if not totals or c < min(totals)} | ({min(totals)} if totals else set()))
    for execs in checkpoints:
        cells = []
        for group in GROUPS:
            values = [v for spec in grouped[group] if (v := interp(load_series(spec["path"]), execs)) is not None]
            cells.append(ms(values))
        tag = f"min(E)={execs}" if totals and execs == min(totals) else str(execs)
        lines.append(f"| {tag} | " + " | ".join(cells) + " |")
    lines += ["", "## 吞吐、崩溃与重启", ""]
    for group in GROUPS:
        for spec in grouped[group]:
            series = load_series(spec["path"])
            total = series[-1][2] if series else 0
            stats = bs.latest_stats(spec["path"] / "manager.log")
            restarts = (spec["path"] / "restarts.txt").read_text().strip() if (spec["path"] / "restarts.txt").is_file() else "0"
            lines.append(f"- {group}/rep{spec['rep']}: 累计 exec {total}（{total / DURATION:.1f}/s），crash 目录 {crash_count(spec['path'])}，"
                         f"VM 重启 {stats.get('vm_restarts')}，manager 重启 {restarts}，CPU {spec['cpus']}")
    lines += ["", "## implicit 四级归因与 U(c) 兑现（implicit_closedloop / implicit_v4）", ""]
    for spec in [sp for g in IMPLICIT_GROUPS for sp in grouped[g]]:
        final = final_cover(spec["path"])
        for path in sorted((spec["path"] / "rounds").glob("r*.json")):
            data = json.loads(path.read_text())
            rows = data.get("rows") or []
            hit = total = 0
            macro = []
            for row in rows:
                predicted = {int(pc) for pc in row.get("u_pcs") or []}
                if predicted:
                    got = len(predicted & final)
                    hit += got
                    total += len(predicted)
                    macro.append(got / len(predicted))
            rate = f"{hit}/{total} = {hit / total:.3f}，按目标平均 {statistics.mean(macro):.3f}" if total else "无"
            lines.append(f"- {spec['group']}/rep{spec['rep']} {path.stem}: t={data.get('triggered_at_s')}s，目标 {data.get('targets')}，"
                         f"T1 Strict {data.get('t1_strict')}，rich 重跑 {data.get('t1_rich_strict', '—')}/{data.get('t1_rich_jobs', '—')}，"
                         f"分流 {data.get('routes', '—')}，T2-R1 {data.get('t2_strict')}/{data.get('t2_jobs')}，"
                         f"四级 {data.get('levels')}，探针 ΔCov {data.get('probe_delta')}，投递 {data.get('written')}，"
                         f"耗时 {data.get('timing_s')}，U(c) 兑现 {rate}")
            if data.get("convert_v4"):
                j2s = data.get("json2syz_v4") or {}
                lines.append(f"  - json2syz_v4: 编译 {j2s.get('compiles')}，触发规则 {j2s.get('with_rules')}，救回（v2 会拒）{j2s.get('rescued')}，"
                             f"其中 strict {j2s.get('rescued_strict')} / reached_p {j2s.get('rescued_reached_p')} / hit_c {j2s.get('rescued_hit_c')}，"
                             f"ΔCov {j2s.get('rescued_delta')}；规则 {j2s.get('rules')}；救回规则 {j2s.get('rescued_rules')}；"
                             f"mount_pass={data.get('mount_pass')}，挂载目标 {data.get('mount_targets')}")
    for spec in grouped.get("implicit_v5_boost", []):
        path = spec["path"] / "boost_samples.jsonl"
        if path.is_file():
            items = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            last = items[-1] if items else {}
            lines.append(f"- implicit_v5_boost/rep{spec['rep']} boost: 区域种子 {last.get('items')}，累计入区 {last.get('saved')}，"
                         f"boost 抽样 {last.get('picks')} 次，末次 share {last.get('share')}")
    lines += ["", "## syzgpt_faithful 各轮", ""]
    for spec in grouped["syzgpt_faithful"]:
        for path in sorted((spec["path"] / "rounds").glob("r*.json")):
            data = json.loads(path.read_text())
            lines.append(f"- rep{spec['rep']} {path.stem}: t={data.get('triggered_at_s')}s，目标 {len(data.get('targets') or [])}，"
                         f"四级 {data.get('levels')}，nonstrict_ok {data.get('nonstrict_ok')}，strict_ok {data.get('strict_ok')}，投递 {data.get('saved')}，"
                         f"DEF_PROGS 补位 {data.get('shot_from_def_progs')}，耗时 {data.get('seconds')}s")
    lines += ["", "## 终覆盖独占", ""]
    unions = {group: set().union(*sets) if sets else set() for group, sets in finals.items()}
    for left, right in itertools.combinations(GROUPS, 2):
        lines.append(f"- {left} 独占于 {right}：{len(unions[left] - unions[right])}；{right} 独占于 {left}：{len(unions[right] - unions[left])}")
    lines += ["", "## API 费用", ""]
    for group, rmb in sorted(ledger_rmb.items()):
        lines.append(f"- {group}: {rmb:.4f} 元")
    lines.append(f"- 合计 {sum(ledger_rmb.values()):.4f} 元（每波上限 {API_CAP:.2f} 元）")
    out.write_text("\n".join(lines) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wave", type=int, required=True)
    parser.add_argument("--groups", nargs="+", choices=ALL_GROUPS, default=list(ALL_GROUPS))
    parser.add_argument("--pin-workers", action="store_true")
    parser.add_argument("--review-only", nargs="*", type=Path)
    parser.add_argument("--dry-run", action="store_true", help="assign cores and ports, write nothing, start nothing")
    args = parser.parse_args()
    global GROUPS
    GROUPS = tuple(group for group in ALL_GROUPS if group in args.groups)
    if {"implicit_v5_2x80", "implicit_v5_2x80_ext4"} <= set(GROUPS):
        LAYOUT["syzgpt_faithful"] = (0, None)  # both v5 arms share NUMA1 (16-31), as v5/boost did in Wave 6
    if args.review_only:
        write_review(args.review_only, args.review_only[-1] / "FINAL_CLOSEDLOOP_8C_REVIEW.md")
        return
    if hashlib.sha256(CORPUS.read_bytes()).hexdigest() != CORPUS_SHA:
        raise SystemExit("12h corpus.db digest changed")
    if len(bs.pcs_of(BASELINE.read_bytes())) != BASELINE_N:
        raise SystemExit("baseline cover is not 78942 PCs")
    if "syzgpt_faithful" in GROUPS and not sf.REPAIR_BIN.is_file():
        raise SystemExit(f"missing {sf.REPAIR_BIN}")
    if "implicit_v4" in GROUPS and not iv4.MANAGER_V4.is_file():
        raise SystemExit(f"missing {iv4.MANAGER_V4}")
    if any(g in GROUPS for g in V5_GROUPS) and not iv5.MANAGER_V5.is_file():
        raise SystemExit(f"missing {iv5.MANAGER_V5}")
    if any(V5_OPTS.get(g, {}).get("convert_v4") for g in GROUPS) and not iv5.cv.JSON2_V4.is_file():
        raise SystemExit(f"missing {iv5.cv.JSON2_V4}")
    if args.dry_run:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            for row in assign(Path(tmp), args.wave):
                print(json.dumps({k: (str(v) if k == "path" else v) for k, v in row.items()}))
        return
    tag = "-".join({"native": "nat", "implicit_closedloop": "imp", "syzgpt_faithful": "sgf", "implicit_v4": "iv4",
                    "implicit_v5": "iv5", "implicit_v5_boost": "iv5b", "implicit_v5_2x80": "iv5x2",
                    "implicit_v5_2x80_ext4": "iv5x2e"}[g] for g in GROUPS)
    run_dir = HERE / f"runs_closedloop_v2_8c_plateau4h_w{args.wave}_{tag}_{time.strftime('%Y%m%d-%H%M%S')}"
    run_dir.mkdir()
    (run_dir / "run_args.json").write_text(json.dumps({"groups": list(GROUPS), "wave": args.wave, "pin_workers": args.pin_workers,
                                                       "strict": "exact", "syzgpt": "syzgpt_faithful",
                                                       "v5_opts": {g: V5_OPTS[g] for g in GROUPS if g in V5_OPTS}}, indent=2) + "\n")
    log(f"RUN_DIR {run_dir}")
    specs = assign(run_dir, args.wave)
    (run_dir / "corpus_source.json").write_text(json.dumps({"path": str(CORPUS), "bytes": CORPUS_BYTES, "sha256": CORPUS_SHA,
                                                            "records": 9650, "baseline_pcs": BASELINE_N}, indent=2) + "\n")
    for spec in specs:
        preload(spec)
        write_cfg(spec["path"], spec["port"], spec["cpus"])
    nodes = pickle.loads(bs.NODES.read_bytes()) if any(g in GROUPS for g in IMPLICIT_GROUPS) else {}
    shared = cl.SharedBudget(API_CAP, run_dir / "api_ledger.jsonl")
    procs = {}
    restarts = {spec["group"]: 0 for spec in specs}
    for spec in specs:
        procs[spec["group"]] = start_group(spec)
        log(f"started {spec['group']} pid={procs[spec['group']].pid} numa={spec['numa']} cpus={spec['cpus']} port={spec['port']}")
    (run_dir / "pids.json").write_text(json.dumps({group: proc.pid for group, proc in procs.items()}, indent=2) + "\n")
    started = time.time()
    (run_dir / "started.txt").write_text(f"{started}\n")
    by_group = {spec["group"]: spec for spec in specs}
    threads = []
    if "implicit_closedloop" in by_group:
        threads.append(threading.Thread(target=implicit_worker, args=(by_group["implicit_closedloop"], nodes, shared, started, args.pin_workers)))
    if "implicit_v4" in by_group:
        threads.append(threading.Thread(target=implicit_v4_worker, args=(by_group["implicit_v4"], nodes, shared, started, args.pin_workers)))
    V5_READY.clear()
    V5_READY.update({group: threading.Event() for group in V5_GROUPS if group in by_group})
    for group in V5_GROUPS:
        if group in by_group:
            threads.append(threading.Thread(target=implicit_v5_worker, args=(by_group[group], nodes, shared, started, args.pin_workers)))
    if "syzgpt_faithful" in by_group:
        threads.append(threading.Thread(target=syzgpt_worker, args=(by_group["syzgpt_faithful"], shared, started, args.pin_workers)))
    for thread in threads:
        thread.start()
    next_sample = 0
    while True:
        elapsed = int(time.time() - started)
        if elapsed >= next_sample or elapsed >= DURATION:
            mark = min(next_sample, DURATION) if elapsed < DURATION else DURATION
            full = mark % COVER_PERIOD == 0 or mark >= DURATION
            for spec in specs:
                try:
                    bs.append_sample(spec["path"] / "samples.csv", bs.sample(spec["path"], mark, cl.GroupBudget(shared, spec["group"]), full))
                except Exception as exc:  # noqa: BLE001
                    log(f"sample error {spec['group']} {exc}")
                if spec["group"] == "implicit_v5_boost":
                    try:
                        boost_sample(spec, mark)
                    except Exception as exc:  # noqa: BLE001
                        log(f"boost sample error {exc}")
            log(f"heartbeat t={mark} rmb={shared.rmb:.3f} by_group={ {k: round(v, 3) for k, v in shared.by_group.items()} }")
            next_sample += SAMPLE_PERIOD
        if elapsed >= DURATION:
            break
        for spec in specs:
            proc = procs[spec["group"]]
            if proc.poll() is None or restarts[spec["group"]] >= 3:
                continue
            restarts[spec["group"]] += 1
            (spec["path"] / "restarts.txt").write_text(f"{restarts[spec['group']]}\n")
            log(f"restart {spec['group']} n={restarts[spec['group']]} rc={proc.returncode}")
            try:
                procs[spec["group"]] = start_group(spec, allow_existing=True)
            except Exception as exc:  # noqa: BLE001
                log(f"restart failed {exc}")
        time.sleep(5)
    for spec in specs:
        bs.stop_process(procs[spec["group"]])
    for thread in threads:
        thread.join(timeout=600)
    try:
        write_review([run_dir], run_dir / f"FINAL_CLOSEDLOOP_V2_8C_W{args.wave}_4H_REVIEW.md")
    except Exception:  # noqa: BLE001
        log(traceback.format_exc())
    log("RUN_WAVE_DONE")


if __name__ == "__main__":
    main()
