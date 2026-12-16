# ImplicitFuzz

Closed-loop seed synthesis for syzkaller on Linux 6.1.

`impl/` is the system. `experiments/` is how the paper runs were driven. `experiments/rq1_summary.json` is the 12-hour sampler summary (t=7200, t=7500, t=43200) and the per-arm API cost. Raw logs, corpora, the kernel image, and built binaries are not in this repository. No API key is stored here.

## impl/ — the system

| File | Role |
|---|---|
| `closed_loop.py` | One round: T1, one rich anchor, T2, two probe VMs, seed admission |
| `probe.py` | Target selection, prompts, probe VM, coverage alignment |
| `rank.py` | Static reachable set `U(c)` |
| `convert.py`, `json2syz/` | Compile model JSON to a syz program, including the repair rules |
| `overlay/` | syzkaller patches: accept enrich seeds, dual anchormap. Apply with `tools/apply_overlay.sh` |
| `strict.py` | A program is strict only when a line starts with `strict ok` |
| `extract_json.py` | Take the JSON array out of a model reply |
| `model.py` | DeepSeek client. The model id is `deepseek-flash` unless `DEEPSEEK_MODEL` is set |
| `suite.py` | Start syz-manager, screen programs, drop slow calls |
| `fork.py`, `fork_attr.py`, `fork_inline.py` | Where a probe stopped on the CFG |
| `mount_pass.py` | Optional `syz_mount_image` path. Off in the 12-hour run |
| `closed_loop_bandit.py`, `rank_bandit.py` | Earlier bandit selector. The 12-hour run uses `closed_loop.py` |

## experiments/ — the paper runs

| File | Role |
|---|---|
| `rq1_12h.py` | 12-hour cold start: native, SyzGPT, ImplicitFuzz. Inject at 2 h and 6 h, 80 targets each |
| `campaign.py` | Core assignment, sampling, per-arm workers used by `rq1_12h.py` |
| `campaign_earlier.py` | Earlier 4-hour wave driver |
| `syzgpt.py`, `syzgpt/` | SyzGPT baseline. Upstream prompts are not vendored; SHA-256 pins are in `syzgpt.py`. Upstream: https://github.com/QGrain/SyzGPT |
| `nollm/` | No-LLM mutator used as the probe control |
| `checks/` | Smoke tests and offline checks |

## Build

syzkaller pin: `d30566576f7a27c00eed678f3c2750c9b3c87473`.

```sh
git clone https://github.com/google/syzkaller
cd syzkaller && git checkout d30566576f7a27c00eed678f3c2750c9b3c87473
/path/to/ImplicitFuzz/tools/apply_overlay.sh "$PWD"
```

`impl/json2syz/go.mod` and `experiments/nollm/go.mod` replace `github.com/google/syzkaller` with a local checkout. Point that line at the checkout above, then `go build`. Put `syz-manager-v5`, `json2syz_v4`, and `syz-describe` in `bin/` at the repository root (gitignored).

`impl/suite.py` and `impl/probe.py` still name the kernel object, kernel source, syzkaller tree, and on-disk corpora used for the runs (`KERNEL_OBJ`, `SRC`, `SYZKALLER`, and the `LAB` tree). Change those before a run on another machine.

The model key is `DEEPSEEK_API_KEY`, or one line `DEEPSEEK_API_KEY=...` in `~/.config/implicitfuzz/deepseek.env`. ImplicitFuzz uses temperature 1.0 and enables reasoning only for T2. The SyzGPT baseline uses temperature 0.5 with reasoning disabled.

## License

Apache License 2.0. The overlay is derived from syzkaller; see `NOTICE`.
