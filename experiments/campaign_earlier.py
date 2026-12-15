#!/usr/bin/env python3
"""8-core 4h plateau wave: native, syzgpt_full, implicit_closedloop on the frozen 12h corpus.

One wave = one replica per group. Run waves 1, 2, 3 in series to reach N=3; write_review
aggregates every finished wave directory it is given. The API cap stops model calls only.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import pickle
import shutil
import socket
import statistics
import threading
import time
import traceback
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "impl"))

import probe as cl

bs = cl.bs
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
API_CAP = 25.0
QEMU_MAX_S = 18000
GROUPS = ("native", "syzgpt_full", "implicit_closedloop")
# User-fixed layout: NUMA1 16-31 holds implicit and syzgpt, NUMA0 holds native.
LAYOUT = {"implicit_closedloop": (1, list(range(16, 24))), "syzgpt_full": (1, list(range(24, 32))), "native": (0, None)}
IMP_PLAN = ((1, None, 65), (2, 5400, 25))
SYZ_M = 100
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


def assign(run_dir: Path, wave: int) -> list[dict]:
    free = set(bs.free_cores())
    rows = []
    taken: set[int] = set()
    port = 18720 + wave * 10
    for group in GROUPS:
        node, cores = LAYOUT[group]
        if cores is None:
            pool = [core for core in sorted(free) if core <= 15 and core not in taken]
            if len(pool) < 8:
                raise SystemExit(f"NUMA0 has only {len(pool)} idle physical cores with idle siblings: {pool}")
            cores = pool[:8]
        busy = [core for core in cores if core not in free]
        if busy:
            raise SystemExit(f"{group}: cores {busy} or their N+32 siblings are busy; free={sorted(free)}")
        if any((core <= 15) != (node == 0) for core in cores):
            raise SystemExit(f"{group}: cores {cores} cross NUMA nodes")
        taken |= set(cores)
        while not port_free(port):
            port += 1
        rows.append({"group": group, "rep": wave, "numa": node, "cpus": cores, "siblings": [core + 32 for core in cores],
                     "port": port, "seed": 20261210 + wave, "path": run_dir / group / f"rep{wave}"})
        port += 1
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


def implicit_worker(spec: dict, nodes: dict, shared: cl.SharedBudget, started: float) -> None:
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


def syzgpt_worker(spec: dict, shared: cl.SharedBudget, started: float) -> None:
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
        log(f"trigger syzgpt_full round {number} t={when:.0f} M={SYZ_M}")
        try:
            out = bs.syzgpt_round(spec["path"], cl.GroupBudget(shared, "syzgpt_full", "syzgpt"), SYZ_M, number,
                                  spec["seed"], round(when, 1))
            log(f"syzgpt_full round {number} strict={out.get('strict')} rmb={shared.rmb:.3f}")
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
    grouped = {group: [spec for spec in specs if spec["group"] == group] for group in GROUPS}
    lines = ["# 8 核平台期续跑 4 小时（三组同场）", ""]
    lines.append(f"波次 {[d.name for d in wave_dirs]}。每组每波 1 实例：4 台 VM × 2 vCPU，procs=2，8 个同 NUMA 物理核。"
                 f"起点为 12h corpus.db 副本（{CORPUS_BYTES} 字节，sha256 {CORPUS_SHA[:12]}…），基线 {BASELINE_N} PC。"
                 "本文只比较这三组 8 核实例，不引用历史 2 核数据。")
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
    lines += ["", "## implicit_closedloop 四级归因与 U(c) 兑现", ""]
    for spec in grouped["implicit_closedloop"]:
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
            lines.append(f"- rep{spec['rep']} {path.stem}: t={data.get('triggered_at_s')}s，目标 {data.get('targets')}，"
                         f"T1 Strict {data.get('t1_strict')}，T2-R1 {data.get('t2_strict')}/{data.get('t2_jobs')}，"
                         f"四级 {data.get('levels')}，探针 ΔCov {data.get('probe_delta')}，投递 {data.get('written')}，"
                         f"耗时 {data.get('timing_s')}，U(c) 兑现 {rate}")
    lines += ["", "## syzgpt_full 各轮", ""]
    for spec in grouped["syzgpt_full"]:
        for path in sorted((spec["path"] / "rounds").glob("r*.json")):
            data = json.loads(path.read_text())
            lines.append(f"- rep{spec['rep']} {path.stem}: t={data.get('triggered_at_s')}s，目标 {len(data.get('targets') or [])}，strict {data.get('strict')}")
    lines += ["", "## 终覆盖独占", ""]
    unions = {group: set().union(*sets) if sets else set() for group, sets in finals.items()}
    for left, right in (("native", "syzgpt_full"), ("native", "implicit_closedloop"), ("syzgpt_full", "implicit_closedloop")):
        lines.append(f"- {left} 独占于 {right}：{len(unions[left] - unions[right])}；{right} 独占于 {left}：{len(unions[right] - unions[left])}")
    lines += ["", "## API 费用", ""]
    for group, rmb in sorted(ledger_rmb.items()):
        lines.append(f"- {group}: {rmb:.4f} 元")
    lines.append(f"- 合计 {sum(ledger_rmb.values()):.4f} 元（每波上限 {API_CAP:.2f} 元）")
    out.write_text("\n".join(lines) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wave", type=int, required=True)
    parser.add_argument("--review-only", nargs="*", type=Path)
    args = parser.parse_args()
    if args.review_only:
        write_review(args.review_only, args.review_only[-1] / "FINAL_CLOSEDLOOP_8C_REVIEW.md")
        return
    if hashlib.sha256(CORPUS.read_bytes()).hexdigest() != CORPUS_SHA:
        raise SystemExit("12h corpus.db digest changed")
    if len(bs.pcs_of(BASELINE.read_bytes())) != BASELINE_N:
        raise SystemExit("baseline cover is not 78942 PCs")
    run_dir = HERE / f"runs_closedloop_8c_plateau4h_w{args.wave}_{time.strftime('%Y%m%d-%H%M%S')}"
    run_dir.mkdir()
    log(f"RUN_DIR {run_dir}")
    specs = assign(run_dir, args.wave)
    (run_dir / "corpus_source.json").write_text(json.dumps({"path": str(CORPUS), "bytes": CORPUS_BYTES, "sha256": CORPUS_SHA,
                                                            "records": 9650, "baseline_pcs": BASELINE_N}, indent=2) + "\n")
    for spec in specs:
        preload(spec)
        write_cfg(spec["path"], spec["port"], spec["cpus"])
    nodes = pickle.loads(bs.NODES.read_bytes())
    shared = cl.SharedBudget(API_CAP, run_dir / "api_ledger.jsonl")
    procs = {}
    restarts = {spec["group"]: 0 for spec in specs}
    for spec in specs:
        procs[spec["group"]] = bs.start_manager(spec["path"], spec["group"], spec["cpus"], QEMU_MAX_S, preload_corpus=True)
        log(f"started {spec['group']} pid={procs[spec['group']].pid} numa={spec['numa']} cpus={spec['cpus']} port={spec['port']}")
    (run_dir / "pids.json").write_text(json.dumps({group: proc.pid for group, proc in procs.items()}, indent=2) + "\n")
    started = time.time()
    (run_dir / "started.txt").write_text(f"{started}\n")
    by_group = {spec["group"]: spec for spec in specs}
    threads = [
        threading.Thread(target=implicit_worker, args=(by_group["implicit_closedloop"], nodes, shared, started)),
        threading.Thread(target=syzgpt_worker, args=(by_group["syzgpt_full"], shared, started)),
    ]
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
                procs[spec["group"]] = bs.start_manager(spec["path"], spec["group"], spec["cpus"], QEMU_MAX_S, allow_existing=True)
            except Exception as exc:  # noqa: BLE001
                log(f"restart failed {exc}")
        time.sleep(5)
    for spec in specs:
        bs.stop_process(procs[spec["group"]])
    for thread in threads:
        thread.join(timeout=600)
    try:
        write_review([run_dir], run_dir / "FINAL_CLOSEDLOOP_8C_W1_4H_REVIEW.md" if args.wave == 1 else run_dir / f"FINAL_CLOSEDLOOP_8C_W{args.wave}_4H_REVIEW.md")
    except Exception:  # noqa: BLE001
        log(traceback.format_exc())
    log("RUN_WAVE_DONE")


if __name__ == "__main__":
    main()
