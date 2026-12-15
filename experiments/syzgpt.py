#!/usr/bin/env python3
"""SyzGPT round that follows /home/xujunru/SyzGPT-main (default prompt type 0, GEN_WITH_DEPS).

Prompt text, DEF_PROGS and the dependency retrieval are loaded from the original
generator/prompts.py and generator/program_retrieval.py files, not retyped. Only
read_prog, replace_unprintables and extract_program_content are copied from
generator/utils.py, because that file imports the original config module.

Per round, as in the original main loop:
  targets = enabled - covered, shuffled; at most max_gen (-m 100) attempts;
  a target already in generation_history is skipped with probability 1 - P/100
  (-P 10) or when it has 3 attempts; otherwise it is regenerated with the last
  failed program as context.
After generation: syz-repair (built from the SyzGPT patch), then syz-describe check.
Entry gate, as in the original manager (-repair, NonStrict load): a program that parses in
NonStrict mode (strict ok or nonstrict ok) and has no disabled call goes straight to
enrich_seeds. Only a program that still fails NonStrict parsing after syz-repair gets at
most 2 LLM repairs with the original repair system prompt (each followed by syz-repair).
A program with a disabled call is dropped without repair. Rounds log both nonstrict_ok
(NonStrict-legal, includes strict) and strict_ok (exact "strict ok" line).
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SYZGPT = Path("/home/xujunru/SyzGPT-main")
ORIG_FILES = {
    "prompts.py": "e49209ef58695f9adbfba11e968993129c19b624a36ca246146756230724a4e8",
    "program_retrieval.py": "f639358b15b6f579e50582e454349bc7c01494e6df03b65a847ee9385d35e03c",
}
REPAIR_BIN = Path("/home/xujunru/ImplicitFuzz-dev/experiments/phase5_global_frontier/e2e_fair_harness/online_closedloop_v3/bin/syz-repair")
CALL_DEP = SYZGPT / "data" / "dependencies" / "call_level" / "call_dependencies_all.json"
SYZ_DEP = SYZGPT / "data" / "dependencies" / "syz_level" / "Syzkaller_deps" / "syz_depend_inout.json"
SHOT = 3
MAX_GEN = 100
REGEN_PROB = 10
TEMPERATURE = 0.5
FREQ_PENALTY = 0
MAX_TOKENS = 8192
LLM_REPAIRS = 2
WORKERS = 8
CALL = re.compile(r"^\s*(?:r\d+\s*=\s*)?([A-Za-z_][A-Za-z0-9_$]*)\(")

sys.path.insert(0, str(ROOT / "impl"))
import strict as strict_check  # noqa: E402


# ---------------------------------------------------------------- original SyzGPT code


def read_prog(prog_path: str) -> str:
    prog_str = ''
    with open(prog_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()
        for line in lines:
            if line and line[0] == '#':
                continue
            prog_str += line
    return prog_str.strip()


def replace_unprintables(s: str) -> str:
    new_s = ''
    for c in s:
        if not c.isprintable() and c != chr(0x0a):
            new_s += '\\x{:02x}'.format(ord(c))
        else:
            new_s += c
    return new_s


def extract_program_content(response_text: str) -> str:
    '''For the generation results of local LLMs'''
    prog_content = ''
    prog_start = 0
    for line in response_text.split('\n'):
        line = line.strip()
        if line == '' or line[0] == '#':
            continue
        if '(' in line or ')' in line:
                if prog_start == 0:
                    prog_start = 1
                prog_content += '%s\n'%line
        elif prog_start == 1:
            break
        if line[:5] == 'User:':
            break
    return prog_content


def _load_original():
    for name, digest in ORIG_FILES.items():
        got = hashlib.sha256((SYZGPT / "generator" / name).read_bytes()).hexdigest()
        if got != digest:
            raise RuntimeError(f"SyzGPT-main/generator/{name} changed: {got}")
    package = types.ModuleType("generator")
    package.__path__ = []
    sys.modules["generator"] = package
    utils = types.ModuleType("generator.utils")
    utils.read_prog = read_prog
    sys.modules["generator.utils"] = utils
    package.utils = utils
    loaded = {}
    for short in ("program_retrieval", "prompts"):
        spec = importlib.util.spec_from_file_location(f"generator.{short}", SYZGPT / "generator" / f"{short}.py")
        module = importlib.util.module_from_spec(spec)
        module.__package__ = "generator"
        sys.modules[f"generator.{short}"] = module
        spec.loader.exec_module(module)
        setattr(package, short, module)
        loaded[short] = module
    return loaded["program_retrieval"], loaded["prompts"]


RETRIEVAL, PROMPTS = _load_original()

ADAPTER = HERE / "syzgpt"
sys.path.insert(0, str(ROOT / "impl"))
from model import MODEL, client  # noqa: E402

# The original builtin_syscalls.json describes SyzGPT's 6.6 syzkaller. random_choose_variant
# must return variants that exist in this d30566576f build, so the adapter's 6.1 export is used.
BUILTIN = json.loads((ADAPTER / "builtin_syscalls.json").read_text())
_API = threading.Semaphore(16)


def prog_calls(text: str) -> list[str]:
    return [m.group(1) for line in text.splitlines() if (m := CALL.match(line.strip()))]


def restrict_deps(deps: dict, known: set[str]) -> tuple[dict, list[str]]:
    """Drop names outside `known` from every depend/depended list and as keys.

    The original data was built for SyzGPT's 6.6 syzkaller. random_choose_variant returns
    [] for a call that is not in builtin_syscalls and random_choose_prog then indexes [0],
    so a call-level dependency missing from this 6.1 build (lookup_dcookie, uselib) raised
    IndexError. With the 6.6 builtin the original never reaches that path.
    """
    dropped = sorted({name for name in deps if name not in known}
                     | {name for v in deps.values() for key in ("depend", "depended") for name in v.get(key, []) if name not in known})
    out = {name: {key: [d for d in v.get(key, []) if d in known] for key in ("depend", "depended")}
           for name, v in deps.items() if name in known}
    return out, dropped


def load_deps() -> tuple[dict, dict]:
    call_dep, _dropped = restrict_deps(json.loads(CALL_DEP.read_text()), set(BUILTIN))
    syz_dep = json.loads(SYZ_DEP.read_text())
    # Layer expansion indexes depends[v] for every listed v; keep only names that have an entry.
    syz_dep, _missing = restrict_deps(syz_dep, set(syz_dep))
    return call_dep, syz_dep


def reverse_index(progs_dir: Path) -> tuple[dict[str, list[str]], set[str]]:
    """Same content as the patched syz-db reverse_index.json: call name -> program files."""
    index: dict[str, list[str]] = {}
    for path in sorted(progs_dir.iterdir()):
        if not path.is_file():
            continue
        for name in dict.fromkeys(prog_calls(path.read_text(errors="replace"))):
            index.setdefault(name, []).append(str(path))
    return index, set(index)


def build_messages(target: str, call_dep: dict, syz_dep: dict, rindex: dict, covered: list[str],
                   prev_progs: list[str]) -> tuple[list[dict], str, dict]:
    msgs, query, _legacy = PROMPTS.GEN_WITH_DEPS(target, call_dep, syz_dep, BUILTIN, rindex, SHOT, covered, prev_progs)
    multi_syz = RETRIEVAL.get_multi_layer_depend(target, syz_dep, 1, RETRIEVAL.DEP_LAYER)
    multi_call = RETRIEVAL.get_multi_layer_depend(target, call_dep, 2, RETRIEVAL.DEP_LAYER)
    defaults = {list(p.keys())[0] if isinstance(p, dict) else "" for p in RETRIEVAL.DEF_PROGS}
    shots = [m["content"] for m in msgs if m["role"] == "user"]
    names = [re.search(r'syscall "([^"]+)"', text).group(1) for text in shots]
    info = {
        "layers_syz": {k: len(v) for k, v in multi_syz["depend"].items()},
        "layers_call": {k: len(v) for k, v in multi_call["depend"].items()},
        "shots": names,
        "shot_from_def_progs": sum(1 for name in names if name in defaults),
        "prev_context": bool(prev_progs),
    }
    return msgs + [{"role": "user", "content": query}], query, info


def ask(messages: list[dict], budget, max_tokens: int = MAX_TOKENS, temperature: float = TEMPERATURE) -> tuple[str, int]:
    for delay in (0, 3, 8, 15):
        if delay:
            time.sleep(delay)
        try:
            with _API:
                response = client().chat.completions.create(
                    model=MODEL, messages=messages, temperature=temperature, frequency_penalty=FREQ_PENALTY,
                    max_tokens=max_tokens, timeout=180, extra_body={"thinking": {"type": "disabled"}},
                )
            budget.add(response.usage)
            return response.choices[0].message.content or "", getattr(response.usage, "completion_tokens", 0) or 0
        except Exception:  # noqa: BLE001
            continue
    return "", 0


def syz_repair(program: str, workdir: Path) -> tuple[str, str]:
    workdir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=workdir) as tmp:
        src, dst = Path(tmp) / "in.syz", Path(tmp) / "out.syz"
        src.write_text(program)
        proc = subprocess.run([str(REPAIR_BIN), "-os", "linux", "-arch", "amd64", str(src), str(dst)],
                              capture_output=True, text=True, timeout=120)
        line = next((row for row in proc.stdout.splitlines() if "Repair" in row), proc.stdout.strip()[-200:])
        return (dst.read_text() if dst.is_file() else program), line


def one_target(target: str, prev_progs: list[str], ctx: dict, budget, gen_dir: Path, tag: str) -> dict:
    msgs, _query, info = build_messages(target, ctx["call_dep"], ctx["syz_dep"], ctx["rindex"], ctx["covered_list"], prev_progs)
    row = {"id": target, "tag": tag, **info, "calls_llm": 1, "repair_tool": "", "llm_repairs": 0, "level": "fail",
           "saved": False, "disabled": []}
    response, out_tokens = ask(msgs, budget)
    response = replace_unprintables(response)
    raw = response.strip()
    program = extract_program_content(response)
    row["completion_tokens"] = out_tokens
    trace = {"messages": msgs, "response": response}
    if not program:
        row["error"] = "no program lines"
        program = raw
    repaired, note = syz_repair(program, gen_dir / "repair_tmp")
    row["repair_tool"] = note
    row["repair_changed"] = repaired.strip() != program.strip()
    program = repaired
    level, detail, bad = strict_check.grade_program(program, ctx["enabled"], prog_calls)
    row["after_tool"] = level
    while level == "fail" and row["llm_repairs"] < LLM_REPAIRS and not budget.blocked():
        row["llm_repairs"] += 1
        fix_msgs = [
            {"role": "system", "content": PROMPTS.SYS_PROMPT_SYZ_REPAIR_SIMP},
            {"role": "user", "content": (
                f"The target syscall is {target}. The program below is invalid.\nError:\n{detail[:1500]}\n"
                f"Program:\n{program[:4000]}\n"
                "Repair it so that it passes syzkaller parsing. Use only syscalls enabled in this VM. "
                + PROMPTS.EXTRA_REQ % target)},
        ]
        fix, _tokens = ask(fix_msgs, budget, 4096, 0.2)
        row["calls_llm"] += 1
        fixed = extract_program_content(replace_unprintables(fix))
        if fixed:
            program, _note = syz_repair(fixed, gen_dir / "repair_tmp")
        level, detail, bad = strict_check.grade_program(program, ctx["enabled"], prog_calls)
    row["level"] = level
    row["nonstrict_ok"] = level in ("strict", "nonstrict")
    row["strict_ok"] = level == "strict"
    row["disabled"] = bad
    row["detail"] = detail.splitlines()[0][:200] if detail else ""
    digest = hashlib.sha1(raw.encode()).hexdigest()
    (gen_dir / f"{digest}.syz").write_text(program)
    (gen_dir / f"{digest}.json").write_text(json.dumps({**trace, "final": program, "row": row}, ensure_ascii=False) + "\n")
    row["file"] = f"{digest}.syz"
    row["contains_target"] = target in prog_calls(program)
    return row


def round_(instance: Path, budget, round_no: int, rng_seed: int, triggered_at: float | None = None,
           targets_override: list[str] | None = None, max_gen: int = MAX_GEN, strict_only: bool = False,
           snapshot=None, live_programs_dir: Path | None = None, seed_dir: Path | None = None) -> dict:
    """One original-style generation batch for one instance."""
    started = time.time()
    rdir = instance / f"round_{round_no:02d}"
    if live_programs_dir is None:
        snap = snapshot(instance / "workdir", rdir)
        live_programs_dir = rdir / "progs"
    else:
        snap = {"copied": True, "unpacked": sum(1 for _ in live_programs_dir.iterdir()), "error": ""}
    rindex, covered = reverse_index(live_programs_dir)
    enabled = {str(n) for n in json.loads((instance / "workdir" / "enabled_calls.json").read_text())}
    call_dep, syz_dep = load_deps()
    ctx = {"rindex": rindex, "covered_list": sorted(covered), "enabled": enabled, "call_dep": call_dep, "syz_dep": syz_dep}
    hist_path = instance / "generation_history.json"
    history: dict[str, list[str]] = json.loads(hist_path.read_text()) if hist_path.is_file() else {}
    gen_dir = instance / "generated_corpus"
    gen_dir.mkdir(parents=True, exist_ok=True)
    seed_dir = seed_dir or instance / "workdir" / "enrich_seeds"
    rng = random.Random(rng_seed)
    random.seed(rng_seed)  # original retrieval samples with the global random module
    pool = sorted(enabled - covered) if targets_override is None else list(targets_override)
    rng.shuffle(pool)
    jobs = []
    skipped = 0
    for target in pool:
        prev = []
        if target in history:
            if rng.randint(1, 100) <= 100 - REGEN_PROB or len(history[target]) >= 3:
                skipped += 1
                continue
            prev = [read_prog(str(gen_dir / fn)) for fn in history[target] if (gen_dir / fn).is_file()]
            prev = [text for text in prev if text]
        jobs.append((target, prev))
        if len(jobs) >= max_gen:
            break

    def run(job):
        target, prev = job
        if budget.blocked():
            return {"id": target, "level": "cap", "saved": False}
        try:
            return one_target(target, prev, ctx, budget, gen_dir, "regen" if prev else "new")
        except Exception as exc:  # noqa: BLE001 - one bad target must not void the round
            return {"id": target, "level": "error", "saved": False, "error": f"{type(exc).__name__}: {str(exc)[:200]}"}

    with ThreadPoolExecutor(max_workers=WORKERS) as executor:
        rows = list(executor.map(run, jobs))
    for index, row in enumerate(rows):
        if row.get("file"):
            history.setdefault(row["id"], []).append(row["file"])
        keep = row.get("level") == "strict" or (not strict_only and row.get("level") == "nonstrict")
        if keep and row.get("file"):
            text = (gen_dir / row["file"]).read_text()
            path = seed_dir / f"r{round_no:02d}_g{index:03d}.syz"
            seed_dir.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".syz.tmp")
            tmp.write_text(text if text.endswith("\n") else text + "\n")
            tmp.replace(path)
            row["saved"] = True
            row["written_at"] = round(time.time(), 1)
    hist_path.write_text(json.dumps(history, indent=1) + "\n")
    levels: dict[str, int] = {}
    for row in rows:
        levels[row.get("level", "?")] = levels.get(row.get("level", "?"), 0) + 1
    summary = {
        "mode": "syzgpt_faithful", "round": round_no, "triggered_at_s": triggered_at, "rng_seed": rng_seed,
        "enabled": len(enabled), "covered_calls": len(covered & enabled), "pool": len(pool), "skipped_history": skipped,
        "targets": [job[0] for job in jobs], "corpus_snap": snap, "levels": levels,
        "nonstrict_ok": sum(1 for row in rows if row.get("nonstrict_ok")),
        "strict_ok": sum(1 for row in rows if row.get("strict_ok")),
        "strict": sum(1 for row in rows if row.get("level") == "strict"), "saved": sum(1 for row in rows if row.get("saved")),
        "llm_repair_calls": sum(row.get("llm_repairs", 0) for row in rows),
        "errors": sum(1 for row in rows if row.get("level") == "error"),
        "shot_from_def_progs": sum(row.get("shot_from_def_progs", 0) for row in rows),
        "seconds": round(time.time() - started, 1), "rows": rows,
    }
    (instance / "rounds").mkdir(exist_ok=True)
    (instance / "rounds" / f"r{round_no:02d}.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    if live_programs_dir == rdir / "progs":
        import shutil
        shutil.rmtree(live_programs_dir, ignore_errors=True)
    return summary
