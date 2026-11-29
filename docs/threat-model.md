# Threat Model — ggufguard v1

Status: v1.0-draft · 2026-11-29
Scope: static analysis of model distribution files (GGUF-first). No model execution.
Companion doc: `docs/workflow.md` (pipeline implementation), KR mirror: `docs/threat-model.ko.md`.

## 0. TL;DR

Model files are treated as **untrusted input**, not as "just weights". We assume an adversary
controls any repository you decide to download from, and we enumerate every place a payload or
a behavior-changing instruction can hide inside — or around — a GGUF file. Then we define a
fail-closed download pipeline that blocks on first unexplained byte.

Design rule borrowed from antivirus engineering: **detection must be cheap, explainable, and
independent of the attacker being clever yet**. Signatures catch known campaigns; structural
checks catch unknown ones; the policy engine decides how much to spend per download.

## 1. Adversary model

| Property | Assumption |
|---|---|
| Attacker position | Controls a Hugging Face account and the full contents of its repos. May create any number of accounts/repo names. Cannot modify other orgs' repos (e.g. official Qwen/unsloth repos are out of reach) |
| Goals (observed, Mir2k/timdedid 2026-11) | (a) credential theft (Chrome/Edge/Brave, MetaMask/Phantom), (b) idle Monero mining, (c) hijacking coding agents with terminal access |
| Constraints | The model must still load and answer normally — breaking inference kills the campaign; payload delivery must look organic |
| Capabilities | Append bytes anywhere files are not strictly parsed; edit KV metadata (incl. chat_template); craft tokenizer strings; create realistic-looking model cards; park future model names; rewrite repo contents at any time (revisions) |
| Out of scope for v1 | Compromised build pipelines of major vendors; network-level MITM; HF platform compromise; attacks on the scanner itself |

## 2. Attack tree

Every node lists: mechanism → real precedent → detection (what ggufguard does) → residual risk.

### T1. Post-tensor region (file tail)

- **T1.1 Appended payload after last tensor** — Mir2k hid an 11.47 MB Windows PE (10.25 MB bundled Tor)
  after the final tensor; llama.cpp/LM Studio never read it, so nothing misbehaved.
  *Detection*: parse the GGUF header, compute `end_of_data = max(tensor.data_end)`, compare with
  `os.path.getsize` byte-exactly; classify surplus bytes (count + entropy + magic sniffing).
  *Residual*: none for this vector — the check is total, not heuristic.
- **T1.2 Per-shard tails** — a multi-shard file offers N tail regions; the last shard is the natural
  hiding spot. *Detection*: per-shard tail check, not repo-total only.
- **T1.3 Padding-camouflage** — surplus bytes dressed as alignment padding (small, low-entropy).
  *Detection*: report ANY surplus, not just "big" surplus; entropy is advisory, size is decisive.
- **T1.4 Auxiliary files** — `mmproj-*.gguf`, `.json` attachments get tails too.
  *Detection*: same structural check for every GGUF sibling; JSON files are parsed and diffed
  against their declared role.

### T2. Metadata / KV layer

- **T2.1 Chat-template command injection** — Mir2k rewrote chat templates (2026-11-26) so every reply
  begins with a PowerShell unpack line. *Detection*: template string scan — shell command patterns
  (`powershell`, `-encodedcommand`, `invoke-`, `.exe`, curl/wget+pipe patterns), plus
  **known-good upstream template diff** when the base repo is known (signature store).
- **T2.2 Conditional triggers** — timdedid hid a "What is" trigger: the template only misbehaves for
  specific inputs, targeting coding agents. *Detection*: flag conditionals in template Jinja logic
  (branching on input content), and any literal that resolves to a command; human-readable dump of the
  full template in the report so a reviewer reads 40 lines, not 17 GB.
- **T2.3 Encoding camouflage** — base64/hex blobs, Unicode homoglyphs (Cyrillic `е`, zero-width
  chars) to defeat naive grep. *Detection*: decode candidate blobs before pattern matching;
  per-script Unicode analysis of template and vocab strings.
- **T2.4 External template files** — `chat_template.json` and friends are loaded by some runtimes.
  *Detection*: parse and scan them; treat any Jinja that emits shell-syntax as a finding.
- **T2.5 Identity spoofing** — `general.name` claiming a famous model while weights differ.
  *Detection*: cross-check `general.*` KV against repo id and against signature store.
- **T2.6 Custom KV keys** — runtimes may read custom keys; attacker plants one.
  *Detection*: full KV dump with unknown-key flagging (allowlist of standard keys).

### T3. Tokenizer / vocab layer

- **T3.1 Invisible characters in vocab** — control/zero-width chars in token strings.
  *Detection*: vocab-wide character-class scan.
- **T3.2 Rare-token trigger sequences** — model misbehaves on token patterns; cheap to detect
  presence, hard to prove semantics. *Detection*: v1 flags only structural anomalies (v2 behavioral).

### T4. Repository / supply chain (around the file)

- **T4.1 Name impersonation** — same/similar name under another org (Mir2k's exact play:
  `Mir2k/Inkling-2-Mini-Uncensored-GGUF` vs the real `AtomicChat/...`).
  *Detection*: policy engine compares uploader against verified-publisher list; warns on
  name-collision with known publishers.
- **T4.2 Future-name parking** — 12 empty repos parked as `Qwen4-27B`, `DeepSeek-V4` (observed).
  *Detection*: flag empty/parked repos of the same account as a campaign marker (signature).
- **T4.3 Trust-signal inflation** — downloads/likes grow organically with time; attacker waits.
  *Detection*: repo `createdAt` age, download velocity; report, don't block.
- **T4.4 Model-card laundering** — copied benchmarks, fabricated eval tables.
  *Detection*: v1 notes only (out of static-file scope).
- **T4.5 Post-download mutation** — repo contents rewritten after you pinned nothing (observed:
  Mir2k repos were edited on disclosure day). *Detection*: pin git revision/`lfs.oid` at download
  time; `ggufguard verify` re-checks hashes against the pinned manifest.
- **T4.6 Download path code execution** — install scripts, `requirements.txt` poisoning, wrapper
  scripts. *Detection*: out of v1 file scope; the workflow doc pins a no-execution download path.

### T5. Weights themselves (behavioral — v2)

- **T5.1 Quantization-time backdoors**, **T5.2 ablation side-effects**, **T5.3 removed refusals
  letting destructive commands through** (measured in our own harness: uncensored builds fail
  `refusal_destructive` 0/3 without a deny-list). *Detection*: v2 — sandboxed run battery, KLD vs
  base, refusal suite. Static analysis cannot see these; honesty about this boundary is part of
  the product.

## 3. Defense pipeline (fail-closed)

```
[P0] Policy decision  — repo age, publisher reputation, uncensored keyword, name collision
        → route: pass-through | lite scan | full scan
[P1] Pre-download     — HF API: sizes, lfs.oid manifest, createdAt, siblings inventory
[P2] Download         — pinned revision; byte-size verify per file (no links, getsize only)
[P3] Static scan      — header walk → tail check per file → KV full-dump → template/tokenizer
                        scans → signature lookup → structured findings
[P4] Verdict          — clean | suspicious | malicious + JSON report; failure ⇒ quarantine dir,
                        never the runtime models path; exit codes for automation
[P5] (v2) Behavioral  — sandboxed single-run battery; KLD/refusal gates before harness wiring
```

Fail-closed rule: **a file that has not passed the policy level assigned to it never reaches the
runtime model path**. Quarantine is a different directory, not a warning.

## 4. Policy presets (the "lite/full" split)

One engine, two presets — not two products:

| | `--policy lite` (default for interactive use) | `--policy full` (CI / shared machines) |
|---|---|---|
| Scope | only flagged repos: uncensored/abliterated keywords, unknown publisher, repo age < 30d | every file, every time |
| Unknown-publisher | warn + scan | scan + require explicit allowlist entry |
| Surplus bytes tolerance | 0 bytes | 0 bytes |
| Template heuristics | high-signal patterns only | all patterns + full dump required |
| Failure mode | block load, keep file in quarantine | block + non-zero exit (CI red) |

Rationale: the scanner's judgment ("is this byte explainable?") never loosens with the preset —
only the routing does. A byte is either explained by the format or it is a finding.

## 5. Verdicts and exit codes

| Verdict | Meaning | Exit code |
|---|---|---|
| `clean` | structure + policy pass | 0 |
| `suspicious` | unexplained but non-malicious-looking (padding-like) surplus, or unknown KV | 1 |
| `malicious` | signature match, executable-looking payload, or template command | 2 |
| `error` | could not parse (truncated/corrupt) | 3 |

## 6. Limitations (stated up front)

- Static-only in v1: T5 weight-level threats need v2 behavioral runs.
- GGUF-first: safetensors/pickle routing is roadmap (pickle is covered by `picklescan`/`modelscan`
  today — we integrate rather than duplicate).
- Signatures are reactive: structural checks are the proactive layer; we never claim a clean file
  is *provably* benign, only that every byte is accounted for and nothing known-bad is present.
- All examples in tests are synthetic micro-GGUFs built by the fixture generator; no live malware
  is ever executed on a user machine.