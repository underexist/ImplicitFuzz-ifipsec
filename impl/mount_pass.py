#!/usr/bin/env python3
"""Mount-image pass-through for implicit_v5 (opt-in: closedloop_round(..., mount_pass=True)).

base_suite.SLOW_PREFIXES drops every anchor and program with syz_mount_image*, so the fs/ext4,
fs/fat and fs/quota frontiers never reach the model. With mount_pass on, in the calling thread:
  - syz_mount_image$ext4, $vfat and $msdos are not slow (selection, rich anchors, strict check);
    every other slow call, including the other syz_mount_image variants, stays blocked.
  - the image argument (a zlib blob, 1-5k hex chars in syz2json output) is replaced by
    "<IMG_k>" in the JSON the model sees and restored before json2syz_v2, so the model never
    has to copy hex. Corpus examples in the prompt show the image as "<image omitted>".
  - probe programs with one of these mount calls get 30 s instead of 15 s.
  - selection drops targets whose anchor mounts one of these images and whose function is
    mount-time / on-disk metadata parsing (fill_super, parse_param, jbd2, ...): the image is
    frozen as <IMG_k>, so only post-mount syscall arguments are under the model's control.
base_suite.py and closedloop.py on disk are unchanged. base_suite.is_slow_call,
closedloop.select and closedloop.strict are wrapped in memory; the wrappers act only in a thread inside scope(), so
other arms in the same process (native, v3, v4, v5 without mount_pass) behave as before.
"""

from __future__ import annotations

import json
import re
import threading
from contextlib import contextmanager

import probe as cl
import closed_loop_bandit as iv4

bs = cl.bs
MOUNT_CALLS = frozenset({"syz_mount_image$ext4", "syz_mount_image$vfat", "syz_mount_image$msdos"})
MOUNT_PROBE_S = 30
PLACEHOLDER = re.compile(r"^<IMG_(\d+)>$")
IMAGE_TEXT = re.compile(r'"\$[A-Za-z0-9+/=_-]{64,}"')  # compressed image in syz text form
NOTE = ('JSON 中形如 "<IMG_0>" 的字符串是文件系统镜像占位符，真实镜像由工具在编译前回填。'
        "输出时请在原参数位置原样保留该占位符，不要展开、改写或自造镜像数据。"
        "<IMG_k> 为已挂载镜像必须原样保留，仅通过修改/追加挂载后文件操作或 ioctl 参数触发目标分支。\n")
# Post-mount wins over mount-time (ext4_file_write_iter, ext4_xattr_set_handle, ...); unmatched functions are kept.
POST_MOUNT = re.compile(r"ioctl|fallocate|xattr|_file_|sync_file|move_extent|migrate|setattr|rename|fiemap|_write|"
                        r"_truncate|_punch|_collapse|_insert_range|_zero_range|_mkdir|_unlink|_link|_symlink|_create|"
                        r"_lookup|_readdir|_fsync|_mmap|_llseek|_getattr|_dio|_buffered|_add_entr|quota", re.I)
MOUNT_TIME = re.compile(r"fill_super|mount|super|parse_param|parse_options|descriptor|_get_tree|_init_fs_context|"
                        r"_load_|_setup_|journal|_feature|_recover|_replay|_orphan|_validate|_check_", re.I)
MOUNT_FILES = ("fs/jbd2/", "fs/ext4/super.c", "fs/ext4/mmp.c", "fs/ext4/block_validity.c", "fs/fat/inode.c",
               "fs/namespace.c", "fs/fs_context.c", "fs/super.c")
SELECT_SLACK = 64

_tls = threading.local()
_lock = threading.Lock()
_orig_is_slow = bs.is_slow_call


def _is_slow(name: str) -> bool:
    if getattr(_tls, "allow", False) and name in MOUNT_CALLS:
        return False
    return _orig_is_slow(name)


def rel(file: str) -> str:
    return (file or "").split("linux-6.1-phase2b-src/", 1)[-1]


def is_mount_time(function: str, file: str) -> bool:
    """Mount-time / on-disk metadata parsing function, i.e. one only the (frozen) image can steer."""
    if POST_MOUNT.search(function or ""):
        return False
    return rel(file).startswith(MOUNT_FILES) or (function or "").startswith("jbd2_") or bool(MOUNT_TIME.search(function or ""))


def install() -> None:
    """Idempotent. Re-wraps closedloop.select / strict if something replaced them after the last call."""
    with _lock:
        if bs.is_slow_call is not _is_slow:
            bs.is_slow_call = _is_slow
        if not getattr(cl.select, "_mount_pass", False):
            inner_select = cl.select

            def select(nodes, anchormap, cover, attempted, limit, enabled, _inner=inner_select):
                if not getattr(_tls, "allow", False):
                    return _inner(nodes, anchormap, cover, attempted, limit, enabled)
                targets, stats = _inner(nodes, anchormap, cover, attempted, limit + SELECT_SLACK, enabled)
                kept = [t for t in targets if not (has_mount(t.get("anchor")) and is_mount_time(t.get("function"), t.get("file")))]
                return kept[:limit], {**stats, "mount_time_dropped": len(targets) - len(kept)}

            select._mount_pass = True
            cl.select = select
        if not getattr(cl.strict, "_mount_pass", False):
            inner = cl.strict

            def strict(raw: str, enabled: set[str], _inner=inner):
                table = getattr(_tls, "images", None)
                return _inner(fill(raw, table) if table else raw, enabled)

            strict._mount_pass = True
            cl.strict = strict


@contextmanager
def scope(allow: bool, images: dict[int, str] | None = None):
    old = (getattr(_tls, "allow", False), getattr(_tls, "images", None))
    _tls.allow, _tls.images = allow, (images or None)
    try:
        yield
    finally:
        _tls.allow, _tls.images = old


def has_mount(program: str) -> bool:
    return any(name in MOUNT_CALLS for name in bs.prog_calls(program or ""))


def mask_json(text: str, start: int = 0) -> tuple[str, dict[int, str]]:
    """Replace mount images in a syz2json array by "<IMG_k>" (k from start). Text without one is returned as is."""
    try:
        items = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return text, {}
    if not isinstance(items, list):
        return text, {}
    table: dict[int, str] = {}
    for item in items:
        if not isinstance(item, dict) or item.get("call") not in MOUNT_CALLS:
            continue
        args = item.get("args")
        img = args.get("img") if isinstance(args, dict) else None
        if isinstance(img, dict) and isinstance(img.get("hex"), str) and not PLACEHOLDER.match(img["hex"]):
            key = start + len(table)
            table[key] = img["hex"]
            args["img"] = f"<IMG_{key}>"
    if not table:
        return text, {}
    return json.dumps(items, indent=2, ensure_ascii=False) + "\n", table


def fill(raw: str, table: dict[int, str] | None) -> str:
    """Restore "<IMG_k>" (bare or as {"hex": "<IMG_k>"}) from table; unknown keys stay as they are."""
    if not raw or not table or "<IMG_" not in raw:
        return raw
    try:
        items = json.loads(raw)
    except json.JSONDecodeError:
        return raw

    def image(value):
        match = PLACEHOLDER.match(value.strip()) if isinstance(value, str) else None
        return {"hex": table[int(match.group(1))]} if match and int(match.group(1)) in table else None

    def walk(value):
        if isinstance(value, str):
            return image(value) or value
        if isinstance(value, dict):
            if set(value) == {"hex"}:
                restored = image(value["hex"])
                if restored:
                    return restored
            return {key: walk(item) for key, item in value.items()}
        if isinstance(value, list):
            return [walk(item) for item in value]
        return value

    return json.dumps(walk(items), ensure_ascii=False)


def mask_syz_text(text: str) -> str:
    return IMAGE_TEXT.sub('"<image omitted>"', text)


def rich_for(dual: dict, parent: int, enabled: set[str]) -> tuple[str, str]:
    """iv4.rich_for with the mount calls allowed and the char limit measured without the image."""
    entry = dual.get(f"{parent + 5:#x}") or {}
    rich = entry.get("rich")
    if not rich:
        return "", "none"
    prog = rich.get("prog") or ""
    calls = bs.prog_calls(prog)
    if len(calls) > iv4.RICH_MAX_CALLS:
        return "", "calls"
    if len(mask_syz_text(prog)) > iv4.RICH_MAX_CHARS:
        return "", "chars"
    if any(name not in enabled for name in calls):
        return "", "disabled"
    if any(_orig_is_slow(name) and name not in MOUNT_CALLS for name in calls):
        return "", "slow"
    return prog, "ok"
