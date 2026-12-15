#!/usr/bin/env python3
"""json2syz_v4 + generic blob vault for implicit_v5 (opt-in: closedloop_round(..., convert_v4=True)).

  - bs.compile_json is wrapped in memory: a thread inside scope(cfg) compiles with
    bin/json2syz_v4 (deterministic repair rules, JSON2SYZ_ENABLED = this instance's enabled
    calls); every other thread still uses the original json2syz_v2. base_suite.py and the v2
    binary are unchanged.
  - When v4 accepts a program and reports rules, the same JSON is also compiled with v2. A
    program v2 rejects is counted as rescued by v4. last() returns {ok, rules, rescued} for
    the latest compile in this thread.
  - Blob vault: any {"hex": ...} buffer longer than BLOB_MIN bytes in the model-visible JSON
    (anchors, rich anchors) becomes "<BLOB_k>" and is restored right before compiling. Long
    hex strings in corpus examples become "<blob omitted>".
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
from contextlib import contextmanager
from pathlib import Path

import probe as cl

bs = cl.bs
HERE = Path(__file__).resolve().parent
JSON2_V4 = HERE.parent / "bin" / "json2syz_v4"
BLOB_MIN = 256  # bytes; syz2json already writes printable data as strings, so a hex object is non-printable
PLACEHOLDER = re.compile(r"^<BLOB_(\d+)>$")
HEX_TEXT = re.compile(r'"[0-9a-f]{%d,}"' % (2 * BLOB_MIN + 1))
NOTE = ('JSON 中形如 "<BLOB_0>" 的字符串是长二进制缓冲区占位符，真实字节由工具在编译前回填。'
        "输出时请在原参数位置原样保留该占位符，不要展开、改写或自造这些字节。\n")

_tls = threading.local()
_lock = threading.Lock()
_orig_compile = bs.compile_json


def _parse(proc: subprocess.CompletedProcess) -> tuple[bool, str, bool, list, str]:
    err = proc.stderr.decode(errors="replace").strip()
    if proc.returncode == 0 and proc.stdout.strip():
        rules: list = []
        try:
            rules = list(json.loads(err.splitlines()[-1]).get("coercions") or [])
        except (json.JSONDecodeError, IndexError):
            pass
        return True, proc.stdout.decode(), bool(rules), rules, ""
    return False, "", False, [], err[:500]


def _compile(raw: str) -> tuple[bool, str, bool, list, str]:
    cfg = getattr(_tls, "cfg", None)
    if not cfg:
        return _orig_compile(raw)
    raw = fill(raw, cfg.get("blobs"))
    env = {**os.environ, "JSON2SYZ_ENABLED": str(cfg["enabled_path"])}
    out = _parse(subprocess.run([str(JSON2_V4)], input=raw.encode(), capture_output=True, env=env))
    ok, _syz, _coerced, rules, _err = out
    rescued = None
    if ok and rules:
        rescued = not _orig_compile(raw)[0]
    _tls.last = {"ok": ok, "rules": rules, "rescued": rescued}
    return out


def install() -> None:
    """Idempotent."""
    with _lock:
        if bs.compile_json is not _compile:
            bs.compile_json = _compile


@contextmanager
def scope(cfg: dict | None):
    old = (getattr(_tls, "cfg", None), getattr(_tls, "last", None))
    _tls.cfg, _tls.last = cfg, None
    try:
        yield
    finally:
        _tls.cfg, _tls.last = old


def last() -> dict | None:
    return getattr(_tls, "last", None)


def mask_json(text: str, start: int = 0) -> tuple[str, dict[int, str]]:
    """Replace hex buffers longer than BLOB_MIN bytes by "<BLOB_k>" (k from start)."""
    try:
        items = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return text, {}
    table: dict[int, str] = {}

    def walk(value):
        if isinstance(value, dict):
            if set(value) == {"hex"} and isinstance(value["hex"], str) and len(value["hex"]) > 2 * BLOB_MIN:
                key = start + len(table)
                table[key] = value["hex"]
                return f"<BLOB_{key}>"
            return {k: walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        return value

    items = walk(items)
    if not table:
        return text, {}
    return json.dumps(items, indent=2, ensure_ascii=False) + "\n", table


def fill(raw: str, table: dict[int, str] | None) -> str:
    """Restore "<BLOB_k>" (bare or as {"hex": "<BLOB_k>"}); unknown keys stay as they are."""
    if not raw or not table or "<BLOB_" not in raw:
        return raw
    try:
        items = json.loads(raw)
    except json.JSONDecodeError:
        return raw

    def blob(value):
        match = PLACEHOLDER.match(value.strip()) if isinstance(value, str) else None
        return {"hex": table[int(match.group(1))]} if match and int(match.group(1)) in table else None

    def walk(value):
        if isinstance(value, str):
            return blob(value) or value
        if isinstance(value, dict):
            if set(value) == {"hex"}:
                restored = blob(value["hex"])
                if restored:
                    return restored
            return {k: walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        return value

    return json.dumps(walk(items), ensure_ascii=False)


def mask_syz_text(text: str) -> str:
    return HEX_TEXT.sub('"<blob omitted>"', text)
