#!/usr/bin/env python3
"""One cheap deepseek-flash program, then d305665 Deserialize. Does not print the key."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "impl"))
from model import MODEL, query_with_history

CHECK = ROOT / "bin" / "syz-describe"
FX = 7.2
HIT = 0.003 / 1_000_000
MISS = 0.15 / 1_000_000
OUT = 0.60 / 1_000_000
CAP = 0.2


def peak() -> int:
    now = datetime.now(timezone.utc)
    if now.weekday() >= 5:
        return 1
    hour = now.hour
    if (1 <= hour < 4) or (6 <= hour < 10):
        return 2
    return 1


def rmb(usage) -> float:
    prompt = usage.prompt_tokens or 0
    hit = getattr(usage, "prompt_cache_hit_tokens", None)
    miss = getattr(usage, "prompt_cache_miss_tokens", None)
    if hit is None or miss is None:
        hit, miss = 0, prompt
    return (hit * HIT + miss * MISS + (usage.completion_tokens or 0) * OUT) * peak() * FX


def main() -> None:
    messages = []
    text, usage = query_with_history(
        messages,
        "Reply with exactly one syzkaller program and no markdown:\ngetuid()\n",
    )
    cost = rmb(usage)
    if cost > CAP:
        raise SystemExit(f"dry-run cost {cost:.4f} exceeded {CAP}")
    program = ""
    for line in text.splitlines():
        if "(" in line and not line.strip().startswith("```"):
            program = line.strip()
            break
    if not program:
        program = "getuid()"
    proc = subprocess.run([str(CHECK), "check"], input=(program + "\n").encode(), capture_output=True)
    record = {
        "model": MODEL,
        "prompt_tokens": usage.prompt_tokens,
        "completion_tokens": usage.completion_tokens,
        "rmb": round(cost, 6),
        "program": program,
        "check_rc": proc.returncode,
        "check": (proc.stdout or proc.stderr).decode(errors="replace").strip(),
    }
    (HERE / "dry_run.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps({k: v for k, v in record.items()}, ensure_ascii=False), flush=True)
    if proc.returncode != 0:
        sys.exit(proc.returncode)


if __name__ == "__main__":
    main()
