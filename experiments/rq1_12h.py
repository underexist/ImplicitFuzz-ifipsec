#!/usr/bin/env python3
"""RQ1 cold start: native + syzgpt_faithful + implicit_v5_final, 0 h -> 12 h from an empty corpus; one wave = one rep.

Imports online_closedloop_v3/run_wave_v2.py (file unchanged) for core assignment, manager configs, sampling and the
syzgpt_faithful worker (first round at triage, then hourly, as in W3/W5/W7). Overrides, in memory only:
  DURATION 12 h, QEMU_MAX_S 13 h, API_CAP 80 RMB per wave, no corpus preload (empty workdir, 2,361-call old kernel).
  3 VM x 2 vCPU on 6 physical cores per arm (siblings N+32 idle): cores 9/13 (yuec KVM) and 21 stay busy, so neither
  NUMA node has 16 idle cores for two 8-core arms. Two arms share one node, the third is alone on the other; the
  lone arm rotates with the wave (w1 implicit_v5_final, w2 syzgpt_faithful, w3 native).
implicit_v5_final = implicit_v5 + json2syz_v4 + blob vault (convert_v4=True), mount_pass=False, syz-manager-v5
without -boost; two rounds of 80 targets at absolute t=2 h and t=6 h.

  run_rq1.py --wave N [--dry-run]     one wave
  run_rq1.py --check RUN_DIR          exit 1 if the wave looks abnormal
  run_rq1.py --review RUN_DIR...      write RQ1_COLD12H_REVIEW.md into the last dir
"""
import argparse
import collections
import json
import pickle
import re
import statistics
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "impl"))
sys.path.insert(0, str(ROOT / "experiments"))
import campaign as rw  # noqa: E402

cl, bs, iv5, sf = rw.cl, rw.bs, rw.iv5, rw.sf
GROUP = "implicit_v5_final"
GROUPS = ("native", "syzgpt_faithful", GROUP)
PLAN = ((1, 7200, 80), (2, 21600, 80))  # (round, absolute seconds, M)
OPTS = {"mount_pass": False, "convert_v4": True}
RUNS = HERE / "runs_rq1_cold12h"
HANG = re.compile(r"VM \d+: crash: (?:no output|lost connection)")
HANG_TITLE = re.compile(r"^(?:no output|lost connection)")

rw.DURATION = 12 * 3600
rw.QEMU_MAX_S = 13 * 3600
rw.API_CAP = 80.0
rw.PORT_BASE = 19300
rw.GROUPS = GROUPS
rw.VM_COUNT = 3
CORES = 6
LONE = {1: GROUP, 2: "syzgpt_faithful", 0: "native"}  # wave % 3 -> arm alone on its NUMA node
log = rw.log


def assign(run_dir: Path, wave: int) -> list[dict]:
    free = set(bs.free_cores())
    pools = {0: [c for c in sorted(free) if c <= 15], 1: [c for c in sorted(free) if c >= 16]}
    lone = LONE[wave % 3]
    pair = [g for g in GROUPS if g != lone]
    # the pair goes to the node with more idle cores
    pair_node = 0 if len(pools[0]) >= len(pools[1]) else 1
    want = {lone: 1 - pair_node, pair[0]: pair_node, pair[1]: pair_node}
    rows, port = [], rw.PORT_BASE + wave * 10
    for group in GROUPS:
        node = want[group]
        if len(pools[node]) < CORES:
            raise SystemExit(f"{group}: NUMA{node} has {pools[node]} idle, need {CORES}; free={sorted(free)}")
        cores, pools[node] = pools[node][:CORES], pools[node][CORES:]
        while not rw.port_free(port):
            port += 1
        rows.append({"group": group, "rep": wave, "numa": node, "cpus": cores, "siblings": [c + 32 for c in cores],
                     "port": port, "seed": 20261212 + wave, "path": run_dir / group / f"rep{wave}"})
        port += 1
    payload = [{**row, "path": str(row["path"])} for row in rows]
    (run_dir / "assignment.json").write_text(json.dumps({"instances": payload, "free_physical": sorted(free),
                                                         "vm": {"count": rw.VM_COUNT, "cpu": rw.VM_CPU, "mem": rw.VM_MEM}}, indent=2) + "\n")
    return rows


def start_group(spec: dict, allow_existing: bool = False):
    if spec["group"] == GROUP:
        return iv5.start_manager(spec["path"], spec["cpus"], rw.QEMU_MAX_S, False, allow_existing=allow_existing)
    return bs.start_manager(spec["path"], spec["group"], spec["cpus"], rw.QEMU_MAX_S, allow_existing=allow_existing)


def v5_worker(spec: dict, nodes: dict, shared, started: float) -> None:
    for number, when, limit in PLAN:
        at = rw.wait_until(started, spec, when)
        if at is None:
            log(f"missed {GROUP} round {number}")
            return
        if shared.blocked():
            log(f"api cap {shared.rmb:.2f}, skip {GROUP} round {number}")
            return
        log(f"trigger {GROUP} round {number} t={at:.0f} M={limit}")
        try:
            iv5.closedloop_round(spec["path"], spec["cpus"], nodes, shared, limit, number, round(at, 1), log, **OPTS)
        except Exception:  # noqa: BLE001
            log(f"{GROUP} round {number} error\n{traceback.format_exc()}")


def covered_syscalls(spec: dict) -> int:
    """Distinct calls in the final corpus (unpacked from a copy of corpus.db; the live db is not opened)."""
    out = spec["path"] / "final_corpus"
    bs.snapshot_corpus(spec["path"] / "workdir", out)
    names = set()
    for path in (out / "progs").glob("*"):
        names.update(bs.prog_calls(path.read_text(errors="replace")))
    (spec["path"] / "covered_syscalls.json").write_text(json.dumps(sorted(names), indent=0) + "\n")
    return len(names)


def crash_titles(instance: Path) -> list[str]:
    root = instance / "workdir" / "crashes"
    titles = []
    for path in sorted(root.iterdir()) if root.is_dir() else []:
        desc = path / "description"
        title = desc.read_text(errors="replace").strip().splitlines()[0] if desc.is_file() else path.name
        if not HANG_TITLE.match(title):
            titles.append(title)
    return titles


def run(wave: int, dry: bool) -> None:
    if dry:
        with tempfile.TemporaryDirectory() as tmp:
            for row in assign(Path(tmp), wave):
                print(json.dumps({k: (str(v) if k == "path" else v) for k, v in row.items()}))
        for need in (iv5.MANAGER_V5, iv5.cv.JSON2_V4, sf.REPAIR_BIN, bs.MANAGER):
            if not Path(need).is_file():
                raise SystemExit(f"missing {need}")
        return
    RUNS.mkdir(exist_ok=True)
    run_dir = RUNS / f"w{wave}_{time.strftime('%Y%m%d-%H%M%S')}"
    run_dir.mkdir()
    (run_dir / "run_args.json").write_text(json.dumps({
        "wave": wave, "groups": GROUPS, "duration_s": rw.DURATION, "api_cap_rmb": rw.API_CAP, "corpus": "empty",
        "kernel_obj": bs.KERNEL_OBJ, "strict": "exact", GROUP: {"plan": PLAN, **OPTS, "boost": False,
                                                              "manager": str(iv5.MANAGER_V5), "json2syz": str(iv5.cv.JSON2_V4)},
        "syzgpt_faithful": {"max_gen": rw.SYZ_M, "period_s": rw.SYZ_PERIOD}}, indent=2) + "\n")
    log(f"RUN_DIR {run_dir}")
    specs = assign(run_dir, wave)
    for spec in specs:
        rw.write_cfg(spec["path"], spec["port"], spec["cpus"])
    nodes = pickle.loads(bs.NODES.read_bytes())
    shared = cl.SharedBudget(rw.API_CAP, run_dir / "api_ledger.jsonl")
    procs, restarts = {}, {spec["group"]: 0 for spec in specs}
    for spec in specs:
        procs[spec["group"]] = start_group(spec)
        log(f"started {spec['group']} pid={procs[spec['group']].pid} numa={spec['numa']} cpus={spec['cpus']} port={spec['port']}")
    (run_dir / "pids.json").write_text(json.dumps({g: p.pid for g, p in procs.items()}, indent=2) + "\n")
    started = time.time()
    (run_dir / "started.txt").write_text(f"{started}\n")
    by_group = {spec["group"]: spec for spec in specs}
    threads = [threading.Thread(target=v5_worker, args=(by_group[GROUP], nodes, shared, started)),
               threading.Thread(target=rw.syzgpt_worker, args=(by_group["syzgpt_faithful"], shared, started))]
    for thread in threads:
        thread.start()
    next_sample = 0
    while True:
        elapsed = int(time.time() - started)
        if elapsed >= next_sample or elapsed >= rw.DURATION:
            mark = min(next_sample, rw.DURATION) if elapsed < rw.DURATION else rw.DURATION
            full = mark % rw.COVER_PERIOD == 0 or mark >= rw.DURATION
            for spec in specs:
                try:
                    bs.append_sample(spec["path"] / "samples.csv", bs.sample(spec["path"], mark, cl.GroupBudget(shared, spec["group"]), full))
                except Exception as exc:  # noqa: BLE001
                    log(f"sample error {spec['group']} {exc}")
            log(f"heartbeat t={mark} rmb={shared.rmb:.3f} by_group={ {k: round(v, 3) for k, v in shared.by_group.items()} }")
            next_sample += rw.SAMPLE_PERIOD
        if elapsed >= rw.DURATION:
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
        thread.join(timeout=900)
    for spec in specs:
        try:
            log(f"{spec['group']} covered syscalls {covered_syscalls(spec)}")
        except Exception:  # noqa: BLE001
            log(traceback.format_exc())
    try:
        review([run_dir])
    except Exception:  # noqa: BLE001
        log(traceback.format_exc())
    log("RUN_RQ1_DONE")


def load_specs(run_dirs: list[Path]) -> list[dict]:
    specs = []
    for run_dir in run_dirs:
        for row in json.loads((run_dir / "assignment.json").read_text())["instances"]:
            specs.append({**row, "path": Path(row["path"]), "run_dir": run_dir})
    return specs


def metrics(spec: dict) -> dict:
    series = rw.load_series(spec["path"])
    log_text = (spec["path"] / "manager.log").read_text(errors="replace") if (spec["path"] / "manager.log").is_file() else ""
    cov_file = spec["path"] / "covered_syscalls.json"
    return {"series": series, "final_pc": series[-1][1] if series else 0, "execs": series[-1][2] if series else 0,
            "auc": rw.auc(series), "hangs": len(HANG.findall(log_text)), "crashes": crash_titles(spec["path"]),
            "covered_syscalls": len(json.loads(cov_file.read_text())) if cov_file.is_file() else None}


def review(run_dirs: list[Path]) -> Path:
    specs = load_specs(run_dirs)
    m = {id(spec): metrics(spec) for spec in specs}
    by = {g: [s for s in specs if s["group"] == g] for g in GROUPS}
    rmb = collections.Counter()
    for run_dir in run_dirs:
        ledger = run_dir / "api_ledger.jsonl"
        for line in ledger.read_text().splitlines() if ledger.is_file() else []:
            item = json.loads(line)
            rmb[(run_dir.name, item["group"])] += item["rmb"]
    head = "| | " + " | ".join(GROUPS) + " |"
    sep = "| --- |" + " ---: |" * len(GROUPS)
    lines = ["# RQ1 冷启动 12 小时（native / syzgpt_faithful / implicit_v5_final）", "",
             f"波次 {[d.name for d in run_dirs]}。空 corpus 起步，旧内核（{bs.KERNEL_OBJ}，2,361 调用），每组每波 1 实例："
             "3 VM × 2 vCPU，procs=2，6 个同 NUMA 物理核（N+32 空置）。implicit_v5_final = v5 + json2syz_v4 + blob 占位，"
             "mount_pass=False，无 -boost，t=2h / 6h 各 80 目标；syzgpt_faithful 分诊后首轮、之后每小时一轮。数值为 均值 ± 总体标准差。", "",
             "## 墙钟覆盖（rawcover PC）", "", "| 小时 | " + " | ".join(GROUPS) + " |", sep]
    for hour in range(13):
        cells = []
        for g in GROUPS:
            vals = [near[-1] for s in by[g] if (near := [p for t, p, _e in m[id(s)]["series"] if abs(t - hour * 3600) <= rw.SAMPLE_PERIOD and p])]
            cells.append(rw.ms(vals))
        lines.append(f"| {hour} | " + " | ".join(cells) + " |")
    totals = [m[id(s)]["execs"] for s in specs if m[id(s)]["execs"]]
    emin = min(totals) if totals else 0
    rows = {
        "12h PC": lambda s: m[id(s)]["final_pc"],
        "AUC (PC·h)": lambda s: m[id(s)]["auc"],
        f"等执行 PC @ {emin}": lambda s: rw.interp(m[id(s)]["series"], emin) if emin != m[id(s)]["execs"] else m[id(s)]["final_pc"],
        "累计 exec": lambda s: m[id(s)]["execs"],
        "exec/s": lambda s: m[id(s)]["execs"] / rw.DURATION,
        "covered syscalls": lambda s: m[id(s)]["covered_syscalls"],
        "VM 卡死": lambda s: m[id(s)]["hangs"],
        "去重崩溃（剔除 no output）": lambda s: len(set(m[id(s)]["crashes"])),
        "费用（元）": lambda s: rmb[(s["run_dir"].name, s["group"])],
    }
    lines += ["", "## 汇总", "", head, sep]
    for name, fn in rows.items():
        cells = []
        for g in GROUPS:
            vals = [v for s in by[g] if (v := fn(s)) is not None]
            cells.append(rw.ms(vals) if name not in {"exec/s", "费用（元）"} else
                         (" ± ".join(f"{x:.2f}" for x in (statistics.mean(vals), statistics.pstdev(vals))) if len(vals) > 1 else
                          f"{vals[0]:.2f}" if vals else "—"))
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    lines += ["", "## 每实例", ""]
    for s in specs:
        x = m[id(s)]
        lines.append(f"- {s['group']}/rep{s['rep']}: 12h PC {x['final_pc']}，AUC {x['auc']:.0f}，exec {x['execs']}，covered syscalls "
                     f"{x['covered_syscalls']}，卡死 {x['hangs']}，崩溃 {sorted(collections.Counter(x['crashes']).items())}，CPU {s['cpus']}，"
                     f"manager 重启 {(s['path'] / 'restarts.txt').read_text().strip() if (s['path'] / 'restarts.txt').is_file() else 0}")
    lines += ["", "## implicit_v5_final 各轮与 json2syz_v4 救回", ""]
    agg = collections.Counter()
    agg_rules = collections.Counter()
    for s in by[GROUP]:
        for path in sorted((s["path"] / "rounds").glob("r*.json")):
            d = json.loads(path.read_text())
            j = d.get("json2syz_v4") or {}
            for k in ("compiles", "with_rules", "rescued", "rescued_strict", "rescued_reached_p", "rescued_hit_c", "rescued_delta"):
                agg[k] += j.get(k) or 0
            agg_rules.update(j.get("rescued_rules") or {})
            lines.append(f"- rep{s['rep']} {path.stem}: t={d.get('triggered_at_s')}s，目标 {d.get('targets')}，T1 strict {d.get('t1_strict')}，"
                         f"T2 {d.get('t2_strict')}/{d.get('t2_jobs')}，四级 {d.get('levels')}，探针 ΔCov {d.get('probe_delta')}，投递 {d.get('written')}；"
                         f"json2syz_v4 编译 {j.get('compiles')}、触发 {j.get('with_rules')}、救回 {j.get('rescued')}（strict {j.get('rescued_strict')} / "
                         f"reached_p {j.get('rescued_reached_p')} / hit_c {j.get('rescued_hit_c')} / ΔCov {j.get('rescued_delta')}），规则 {j.get('rules')}，"
                         f"救回规则 {j.get('rescued_rules')}")
    lines.append(f"- 合计 {dict(agg)}；救回规则 {dict(agg_rules.most_common())}")
    lines += ["", "## syzgpt_faithful 各轮", ""]
    for s in by["syzgpt_faithful"]:
        for path in sorted((s["path"] / "rounds").glob("r*.json")):
            d = json.loads(path.read_text())
            lines.append(f"- rep{s['rep']} {path.stem}: t={d.get('triggered_at_s')}s，四级 {d.get('levels')}，strict_ok {d.get('strict_ok')}，投递 {d.get('saved')}")
    lines += ["", "## 终覆盖独占（并集）", ""]
    finals = {g: set().union(*[rw.final_cover(s["path"]) for s in by[g]]) if by[g] else set() for g in GROUPS}
    for a, b in ((GROUPS[2], GROUPS[0]), (GROUPS[2], GROUPS[1]), (GROUPS[1], GROUPS[0])):
        lines.append(f"- {a} 独占于 {b}：{len(finals[a] - finals[b])}；{b} 独占于 {a}：{len(finals[b] - finals[a])}")
    lines += ["", f"费用合计 {sum(rmb.values()):.4f} 元（每波上限 {rw.API_CAP:.0f} 元）"]
    out = run_dirs[-1] / "RQ1_COLD12H_REVIEW.md"
    out.write_text("\n".join(lines) + "\n")
    return out


def check(run_dir: Path) -> int:
    """Abnormal = an instance below 10 exec/s, a manager restart, no samples, or a v5 round that errored / did not run."""
    problems = []
    log_path = run_dir.parent / (run_dir.name.split("_")[0] + ".log")  # written by launch_rq1.sh
    text = log_path.read_text(errors="replace") if log_path.is_file() else ""
    if "RUN_RQ1_DONE" not in text:
        problems.append("no RUN_RQ1_DONE")
    if re.search(rf"{GROUP} round \d error|missed {GROUP}", text):
        problems.append("v5 round error/missed")
    for s in load_specs([run_dir]):
        x = metrics(s)
        if x["execs"] / rw.DURATION < 10:
            problems.append(f"{s['group']} {x['execs'] / rw.DURATION:.1f} exec/s")
        if (s["path"] / "restarts.txt").is_file():
            problems.append(f"{s['group']} manager restarted")
        if s["group"] == GROUP and len(list((s["path"] / "rounds").glob("r*.json"))) < 2:
            problems.append("v5 rounds < 2")
    print(json.dumps({"run_dir": str(run_dir), "problems": problems}, ensure_ascii=False))
    return 1 if problems else 0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--wave", type=int)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--check", type=Path)
    parser.add_argument("--review", nargs="+", type=Path)
    args = parser.parse_args()
    if args.check:
        raise SystemExit(check(args.check))
    if args.review:
        print(review(args.review))
        return
    run(args.wave, args.dry_run)


if __name__ == "__main__":
    main()
