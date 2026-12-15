#!/usr/bin/env python3
"""Low-frequency calls against an already unpacked corpus directory.

SyzGPT's stat_lfsc type 1 treats every enabled call missing from the corpus as
LFSC. This script also writes the calls whose occurrence count is under 5.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path

CALL = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_$]*)\(")


def enabled_names(builtin: Path) -> list[str]:
    data = json.loads(builtin.read_text())
    names = []
    for variants in data.values():
        for item in variants:
            names.append(item["Name"])
    return names


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--builtin", type=Path, required=True)
    parser.add_argument("--progs", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    names = enabled_names(args.builtin)
    counts: Counter[str] = Counter()
    for path in args.progs.iterdir():
        if not path.is_file():
            continue
        for line in path.read_text(errors="replace").splitlines():
            match = CALL.match(line)
            if match:
                counts[match.group(1)] += 1
    zero = [name for name in names if counts[name] == 0]
    low = [name for name in names if counts[name] < 5]
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "lfsc_zero.txt").write_text("".join(name + "\n" for name in zero))
    (args.out / "lfsc_lt5.txt").write_text("".join(name + "\n" for name in low))
    print(f"enabled={len(names)} zero={len(zero)} lt5={len(low)} occ_1_to_4={len(low) - len(zero)}")


if __name__ == "__main__":
    main()
