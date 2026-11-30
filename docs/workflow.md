# Workflow — blocking untrusted model files before they reach a runtime

Status: v1.0-draft · 2026-11-29
Reads: `docs/threat-model.md` (why). This doc: the operational flow (how).

## 1. The one rule

**A model file reaches a runtime (LM Studio / llama.cpp / oMLX / Ollama) only through the
quarantine→scan→promote path. Nothing is ever loaded straight from a download directory.**

```
download → quarantine/ → ggufguard scan → [clean] → promote to models/ → register → load
                                      └→ [suspicious|malicious] → stay quarantined + report
```

## 2. CLI surface (v1)

```console
# scan a file or a whole directory (lite policy by default)
$ ggufguard scan ~/.cache/hf-hub/models--Mir2k--Inkling-2-Mini-Uncensored-GGUF/

# explicit policy + JSON report for automation
$ ggufguard scan --policy full --report report.json <path>

# verify already-downloaded files against the pinned manifest (post-download mutation check)
$ ggufguard verify --manifest manifest.json <dir>

# promote a clean file into the runtime models path
$ ggufguard promote <file> --dest ~/models/<name>/

# pull latest campaign signatures (HTTP GET to the signature store; no model downloads)
$ ggufguard update-sigs
```

Exit codes: 0 clean · 1 suspicious · 2 malicious · 3 parse error — CI and scripts branch on these.

## 3. Decision flow (what the engine does per file)

1. **Header walk** — parse GGUF magic/version/tensor-count/KV-count with strict bounds; abort on
   any out-of-bounds read (corrupt ⇒ verdict `error`, never a guess).
2. **Tensor accounting** — compute `end_of_data = max(data_offset + size)`; surplus bytes = findings
   (T1.*), with count/entropy/magic classification.
3. **KV full dump** — every key/value extracted; unknown keys flagged; `general.*` cross-checked
   against repo identity (T2.5/T2.6).
4. **Template analysis** — if `chat_template` exists: dump verbatim into the report; pattern scan
   (shell/exec/encode patterns); Jinja conditional audit; known-good diff via signatures (T2.1–T2.4).
5. **Tokenizer sweep** — vocab strings scanned for invisible characters (T3.1).
6. **Signature lookup** — campaign signatures (repo patterns, template markers, size fingerprints).
7. **Verdict** — aggregate findings under the active policy; write JSON report; exit accordingly.

## 4. Policy routing (lite is the interactive default)

```
repo flags = {uncensored|abliterated keyword} ∪ {publisher unknown} ∪ {repo age < 30d}
  → lite:   flagged ⇒ scan; else warn "unscanned" and pass
  → full:   scan everything, always
```

The scanner's judgment never depends on the preset — only which files get judged.

## 5. Integrations (shipped as docs + optional scripts, not hard deps)

- `hf download` wrapper: download → quarantine → scan → promote (a 20-line wrapper script).
- Local model runner: call `ggufguard scan` in your load wrapper before handing a file to
  LM Studio / llama.cpp / oMLX.
- CI: `ggufguard scan --policy full --report report.json` on any repo that vendors model files.

## 6. Signature store

- `signatures/*.json` in this repo + mirror on Hugging Face Datasets (planned v1.1).
- Schema: campaign id, affected repos/accounts, template markers, size fingerprints, references.
- `update-sigs` fetches and verifies (hash-pinned) — signature updates never execute code.

## 7. What this workflow does NOT claim

- It cannot see inside weights (T5) — that is v2 behavioral verification.
- It cannot prevent a user from manually running a payload — it removes the *reason* templates
  trick users into that, and surfaces every unexplained byte so nothing is invisible.
- `clean` means: every byte accounted for, nothing known-bad, policy satisfied. Not a proof of
  absolute benignity — antivirus honesty applies.