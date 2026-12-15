#!/usr/bin/env python3
"""No-LLM mutation probe on one RQ1 wave's r01+r02 targets. Writes a new directory only.

Budget: for each target, mutate the short anchor once per v5 stage that was actually
probed (T1 if that stage has a probe, plus T2-R1, plus T1-rich). That equals the
number of generated programs v5_final probed in those two rounds.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LAB_V5 = Path("/home/xujunru/ImplicitFuzz-dev/experiments/phase5_global_frontier/e2e_fair_harness/online_closedloop_v5")
sys.path.insert(0, str(ROOT / "impl"))
import suite as bs  # noqa: E402
import closed_loop as iv5  # noqa: E402
import strict as strict_check  # noqa: E402

SRC = LAB_V5 / "runs_rq1_cold12h" / "w1_20261212-151216" / "implicit_v5_final" / "rep1"
MUT = HERE / "nollmmutate"
JSON2 = ROOT / "bin" / "json2syz_v4"
ENABLED = SRC / "round_01" / "enabled_calls.json"
ANCHOR_RE = re.compile(r"起点 JSON：\n(\[.*?\n\])\n", re.S)
CPUS = [14, 15]


def anchor_json(prompt: str) -> str:
    match = ANCHOR_RE.search(prompt)
    if not match:
        raise ValueError("no anchor JSON")
    return match.group(1)


def json_calls(raw: str) -> tuple[str, ...]:
    data = json.loads(raw)
    return tuple(item["call"] for item in data)


def corpus_index(rnd: str, dest: Path) -> dict[tuple[str, ...], list[Path]]:
    """Unpack a copy of the historical round snapshot into dest. Never writes into the snapshot dir."""
    snap = SRC / f"round_{rnd}" / "corpus_snap.db"
    progs = dest / "progs"
    if not progs.is_dir():
        progs.mkdir(parents=True)
        subprocess.run([str(bs.SYZDB), "-os", "linux", "-arch", "amd64", "unpack", str(snap), str(progs)],
                       check=True, capture_output=True)
    index: dict[tuple[str, ...], list[Path]] = {}
    for path in progs.iterdir():
        if not path.is_file():
            continue
        seq = tuple(bs.prog_calls(path.read_text(errors="replace")))
        index.setdefault(seq, []).append(path)
    return index


def to_syz(raw: str) -> str:
    env = {**dict(**{k: v for k, v in __import__("os").environ.items()}), "JSON2SYZ_ENABLED": str(ENABLED)}
    proc = subprocess.run([str(JSON2)], input=raw.encode(), capture_output=True, env=env)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(proc.stderr.decode(errors="replace")[:300])
    return proc.stdout.decode()


def mutants(program: str, n: int, seed: int) -> list[str]:
    proc = subprocess.run([str(MUT), "-n", str(n), "-seed", str(seed)], input=program.encode(),
                          capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.decode(errors="replace")[:300])
    parts = proc.stdout.decode().split("\n---\n")
    return [part if part.endswith("\n") else part + "\n" for part in parts if part.strip()]


def main() -> None:
    out = Path(sys.argv[1])
    out.mkdir(parents=True)
    # Probe looks up instance.parent.parent / probe_cache, so keep two directory levels.
    inst = out / "nollm" / "rep1"
    inst.mkdir(parents=True)
    (inst / "probe").mkdir()
    log_path = out / "run.log"
    logf = log_path.open("w")

    def log(msg: str) -> None:
        print(msg, flush=True)
        logf.write(msg + "\n")
        logf.flush()

    indexes = {rnd: corpus_index(rnd, out / f"corpus_r{rnd}") for rnd in ("01", "02")}
    log(f"corpus indexed r01={sum(len(v) for v in indexes['01'].values())} r02={sum(len(v) for v in indexes['02'].values())}")
    jobs = []
    for rnd, snap in (("01", "t7200.txt"), ("02", "t21600.txt")):
        cover = bs.pcs_of((SRC / "covers" / snap).read_bytes())
        rows = json.loads((SRC / "rounds" / f"r{rnd}.json").read_text())["rows"]
        for row in rows:
            stages = row.get("stages") or {}
            # T1 probe is stored on the stage only when the generated program was strict.
            # Otherwise the same probe is anchor_probe. Count each real probe once.
            n = 0
            if (stages.get("T1") or {}).get("probe"):
                n += 1
            elif row.get("anchor_probe"):
                n += 1
            n += sum(1 for name in ("T2-R1", "T1-rich") if (stages.get(name) or {}).get("probe"))
            if n == 0:
                log(f"no probe {rnd} {row['id']}")
                continue
            prompt = (SRC / f"round_{rnd}" / "gen" / f"{row['id']}.prompt.txt").read_text()
            raw = anchor_json(prompt)
            try:
                anchor = to_syz(raw)
            except Exception as exc:  # noqa: BLE001
                try:
                    seq = json_calls(raw)
                except json.JSONDecodeError:
                    log(f"anchor failed {rnd} {row['id']}: truncated JSON")
                    continue
                cands = indexes[rnd].get(seq) or []
                if not cands:
                    log(f"anchor failed {rnd} {row['id']}: {exc}")
                    continue
                anchor = min(cands, key=lambda path: path.stat().st_size).read_text()
                log(f"anchor corpus {rnd} {row['id']} cands={len(cands)}")
            jobs.append({"round": rnd, "id": row["id"], "n": n, "parent": int(row["parent"], 16),
                         "child": int(row["child"], 16), "anchor": anchor, "cover": cover})
    total = sum(job["n"] for job in jobs)
    log(f"targets={len(jobs)} mutants={total}")
    batch = []
    meta = []
    for job in jobs:
        texts = mutants(job["anchor"], job["n"], seed=int(job["round"]) * 100000 + int(job["id"][1:]))
        for i, text in enumerate(texts):
            name = f"r{job['round']}_{job['id']}_m{i}"
            batch.append((name, text, job))
            meta.append(name)
    log(f"mutants_ok={len(batch)}")
    enabled = set(json.loads(ENABLED.read_text()))
    strict_n = 0
    for _name, text, _job in batch:
        grade, _err, bad, slow = bs.screen_program(text, enabled)
        if strict_check.is_strict(grade) and not bad and not slow:
            strict_n += 1
    log(f"strict={strict_n}")
    started = time.time()
    # Probe in chunks so one boot does not hold 250 programs for hours.
    # New PCs are charged once per round, against that round's baseline, matching v5's running set.
    known = {"01": set(), "02": set()}
    for job in jobs:
        if not known[job["round"]]:
            known[job["round"]] = set(job["cover"])
    known_delta = 0
    hit = reach = 0
    results = []
    chunk = 40
    for start in range(0, len(batch), chunk):
        piece = batch[start:start + chunk]
        by_round: dict[str, list] = {}
        for name, text, job in piece:
            by_round.setdefault(job["round"], []).append((name, text, job))
        for rnd, items in by_round.items():
            outcome, boots = iv5.double_probe(inst, CPUS, f"c{start}_{rnd}", [(n, t) for n, t, _ in items],
                                              known[rnd], log)
            for name, text, job in items:
                got, rc, crashed, n1, n2 = outcome.get(name) or (set(), -1, True, 0, 0)
                delta = got - known[rnd]
                known[rnd] |= got
                known_delta += len(delta)
                h = job["child"] in got
                rch = job["parent"] in got
                hit += int(h)
                reach += int(rch)
                results.append({"name": name, "round": rnd, "id": job["id"], "hit_c": h, "reached_p": rch,
                                "delta": len(delta), "pcs": len(got), "rc": rc, "crashed": crashed,
                                "n1": n1, "n2": n2})
            log(f"chunk {start} round {rnd} n={len(items)} boots={boots} hit={hit} reach={reach} delta={known_delta}")
    summary = {"source": str(SRC), "targets": len(jobs), "candidates": len(batch), "strict": strict_n,
               "reached_p": reach, "hit_c": hit, "probe_new_pcs": known_delta,
               "seconds": round(time.time() - started, 1), "cpus": CPUS}
    (out / "summary.json").write_text(json.dumps({"summary": summary, "results": results}, indent=1) + "\n")
    log(json.dumps(summary))


if __name__ == "__main__":
    main()
