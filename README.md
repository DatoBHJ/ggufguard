# ggufguard

Static security scanner for GGUF model files. Detects appended payloads, poisoned chat
templates, tokenizer anomalies and known malicious campaigns — **without ever running the
model**. Pure standard library: installing a security scanner must not widen the supply
chain it defends.

[한국어 README](README.ko.md) · Threat model: [EN](docs/threat-model.md) / [KO](docs/threat-model.ko.md) ·
Workflow: [EN](docs/workflow.md) / [KO](docs/workflow.ko.md)

## Why

In November 2026 a campaign hid an 11.47 MB Windows trojan **after the last tensor** of
"uncensored" GGUF files — a region llama.cpp and LM Studio never read — and later rewrote chat
templates so replies began with a PowerShell unpack line. Antivirus and pickle scanners gave
no alert. Files that load and answer normally can still carry payloads (see
[docs/threat-model.md](docs/threat-model.md) for the full attack tree).

ggufguard's core check is **exact byte accounting**: it parses the GGUF header, computes where
tensor data must end, and treats every byte after that as a finding. It also dumps and scans
every metadata string — a template that executes a command is visible in plain text, in the
report, not buried in 17 GB.

## Install / use (no dependencies)

```console
$ pip install ggufguard            # or: run from source, see below
$ ggufguard scan model.gguf
CLEAN      model.gguf  findings=0 [-] policy=lite

$ ggufguard scan --policy full --report report.json ~/models/suspicious.gguf
MALICIOUS  suspicious.gguf  findings=2 [malicious] policy=full
  [suspicious] TAIL_SURPLUS : 12058624 bytes after end of tensor data …
  [malicious]  TAIL_MZ_MAGIC: tail starts with DOS/PE 'MZ' magic …
```

Exit codes: `0` clean · `1` suspicious · `2` malicious · `3` parse error.

From source (this repo):

```console
$ python3 -m ggufguard.cli scan --policy full <file>     # with PYTHONPATH=src
```

## What it checks (v1)

| Layer | Checks |
|---|---|
| Structure | strict header walk; exact end-of-data accounting per file and per shard; surplus bytes classified (count, entropy, PE `MZ` magic) |
| Metadata | full KV dump; `general.name` vs requested repo; unknown-key flagging; chat template verbatim dump + shell-command patterns (PowerShell, `-EncodedCommand`, `iex`, curl-pipe, …); base64 blobs decoded and re-scanned; Jinja conditionals surfaced for review |
| Tokenizer | invisible/zero-width/format characters across vocab strings (streamed — constant memory) |
| Campaigns | signature files (v1 ships Mir2k-2026-11) matched against repo, account, template markers, tail magic |
| Policy | `--policy lite` (risk-based triage: uncensored/unknown/new repos) · `--policy full` (scan everything) — the byte accounting never loosens, only routing changes |

## Verify & promote (fail-closed workflow)

```console
$ ggufguard verify manifest.json downloads/     # pinned sizes (+sha256) vs disk
$ ggufguard promote clean.gguf --dest ~/models/my-model/
```

`promote` always full-scans first; only `clean` files move. Nothing reaches a runtime path
without passing the policy level assigned to it.

## Limitations (stated up front)

- Static-only: weight-level backdoors (T5) need behavioral runs — planned v2.
- GGUF-first; safetensors/pickle routing is roadmap (today `picklescan`/`modelscan` cover those).
- `clean` means every byte is accounted for and nothing known-bad is present — not a proof of
  absolute benignity.

## Development

```console
$ python3 -m venv .venv && .venv/bin/pip install -e .[dev]
$ .venv/bin/pytest tests/ -q
```

Tests use synthetic micro-GGUF fixtures (built in-memory by `tests/_ggufbuild.py`) — no real
malware is ever executed. The size table is cross-checked against known-clean real files when
present on the machine.

## License

MIT.