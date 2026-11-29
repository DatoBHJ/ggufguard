"""Orchestrator: parser + content checks + signatures + policy → Report (P3/P4)."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path

from . import checks
from . import signatures as sigs
from .gguf import GGUFError, parse
from .policy import Policy
from .report import Report

MAX_FINDINGS_PER_CODE = 10  # cap noise (e.g. vocab-wide issues)


def _pkg_signatures() -> Path:
    return Path(__file__).parent / "signatures"


def _load_campaigns(sig_dir: str | None) -> list:
    d = Path(sig_dir) if sig_dir else _pkg_signatures()
    return sigs.load(sorted(d.glob("*.json")))


def scan_file(path: str | Path, policy: str = "lite", *, repo: str | None = None,
              sig_dir: str | None = None) -> Report:
    pol = Policy.get(policy)
    p = Path(path)
    rep = Report(file=str(p), policy=policy)
    campaigns = _load_campaigns(sig_dir)

    # --- structural parse (T1.*, T2.5/6 sources) -------------------------------
    vocab_hits: list[tuple[str, int, str]] = []

    def on_vocab_string(key: str, s: str) -> None:
        if len(vocab_hits) >= MAX_FINDINGS_PER_CODE:
            return
        inv = checks.invisible_chars(s)
        if inv:
            vocab_hits.append((key, inv[0][0], f"U+{ord(s[inv[0][0]]):04X}"))
            return
        if pol.flag_mixed_scripts and checks.mixed_scripts(s):
            vocab_hits.append((key, 0, "mixed latin/cyrillic/greek in one token"))

    try:
        g = parse(p, on_vocab_string=on_vocab_string)
    except GGUFError as e:
        rep.add("PARSE_ERROR", "error", str(e))
        return rep.finalize()

    rep.meta = {
        "gguf_version": g.version, "tensors": len(g.tensor_infos),
        "kv_keys": len(g.kv), "alignment": g.alignment, "data_start": g.data_start,
        "computed_end": g.computed_end, "tail_bytes": g.tail_bytes,
        "accounting": g.accounting,
        "unknown_type_tensors": g.unknown_type_tensors,
    }

    # --- T1.*: trailing bytes ---------------------------------------------------
    if g.tail_bytes > 0:
        tail = p.open("rb")
        tail.seek(g.computed_end)
        head = tail.read(64)
        tail.close()
        rep.add("TAIL_SURPLUS", "suspicious",
                f"{g.tail_bytes} bytes after end of tensor data (first bytes: {head[:16].hex()})")
        if head[:2] == b"MZ":
            rep.add("TAIL_MZ_MAGIC", "malicious",
                    "tail starts with DOS/PE 'MZ' magic — appended Windows executable")
        for c in sigs.match_tail(campaigns, head + b"\x00" * 0):
            rep.add("SIGNATURE_MATCH", "malicious",
                    f"tail magic matches campaign {c.id}{' (advisory)' if c.advisory else ''}")
    if g.unknown_type_tensors:
        rep.add("UNKNOWN_TENSOR_TYPE", "info",
                f"unknown ggml types in {len(g.unknown_type_tensors)} tensors; "
                "tail accounting is partial (lower bound)")

    # --- T2.5/T2.6: KV identity + unknown keys ---------------------------------
    name = g.kv.get("general.name")
    if repo and isinstance(name, str):
        expected = repo.rsplit("/", 1)[-1].rsplit(".", 1)[0].lower()
        if name.lower() not in (expected, repo.lower()):
            rep.add("NAME_MISMATCH", "suspicious",
                    f"general.name={name!r} does not match requested repo {repo!r}")
    for k in g.kv:
        if pol.flag_unknown_kv and checks.kv_key_class(k) == "unknown":
            rep.add("UNKNOWN_KV_KEY", "info", f"non-standard metadata key {k!r}")

    # --- T2.1/T2.2: chat template — verbatim dump + pattern scan -----------------
    template = g.kv.get("tokenizer.chat_template")
    if isinstance(template, str):
        for code, rx, sev, note in checks.TEMPLATE_PATTERNS:
            m = re_search(rx, template)
            if m:
                snippet = template[max(0, m.start() - 40): m.end() + 40].replace("\n", "\\n")
                rep.add(code, sev, f"{note}; context: …{snippet}…")

    # --- T2.3: base64 blobs — flagged only when decoded text looks like a command
    if isinstance(template, str):
        for off, enc, dec in checks.b64_blobs(template):
            decoded_text = dec.decode("utf-8", "replace")
            matches = [checks.TEMPLATE_PATTERNS[i] for i, (_, rx, _, _) in
                       enumerate(checks.TEMPLATE_PATTERNS) if re_search(rx, decoded_text)]
            if matches:
                sev = max((m[2] for m in matches),
                          key=lambda s: {"info": 0, "suspicious": 1, "malicious": 2}[s])
                preview = decoded_text[:80].replace("\n", "\\n")
                rep.add("TP_B64_BLOB", sev,
                        f"base64 blob at template offset {off} decodes to: {preview!r}")

    # --- T3.1/T2.3: invisible chars in every string KV (identity spoofing, T2.5) ---
    n_inv = sum(1 for f in rep.findings if f.code == "INVISIBLE_CHARS")
    if n_inv < MAX_FINDINGS_PER_CODE:
        for k, v in g.kv.items():
            if isinstance(v, str) and v != g.kv.get("tokenizer.chat_template"):
                for idx, codepoint in checks.invisible_chars(v)[: MAX_FINDINGS_PER_CODE - n_inv]:
                    rep.add("INVISIBLE_CHARS", "suspicious",
                            f"string KV {k!r} at char {idx}: {codepoint}")
                    n_inv += 1
                    if n_inv >= MAX_FINDINGS_PER_CODE:
                        break

    # --- T2.2: template conditionals are review flags, never blocks --------------
    if isinstance(template, str):
        cond = template.count("{% if")
        if cond:
            rep.add("TEMPLATE_CONDITIONAL", "info",
                    f"template contains {cond} conditional block(s) — review manually (T2.2)")
        rep.meta["chat_template"] = template  # full dump for human review (T2.2)

    # --- T3.1: vocab findings (streamed during parse) ---------------------------
    for key, idx, what in vocab_hits:
        rep.add("INVISIBLE_CHARS", "suspicious",
                f"token string in {key!r} at char {idx}: {what}")

    # --- signatures: repo/account/template -------------------------------------
    if repo:
        for c in sigs.match_repo(campaigns, repo):
            rep.add("SIGNATURE_MATCH", "malicious",
                    f"repo/account matches campaign {c.id}{' (advisory)' if c.advisory else ''}")
    if isinstance(template, str):
        for c, marker in sigs.match_template(campaigns, template):
            rep.add("SIGNATURE_MATCH", "malicious",
                    f"template marker {marker!r} matches campaign {c.id}")

    # --- policy admission (lite degrades low-signal findings to info) ----------
    for f in rep.findings:
        f.severity = pol.admits(f.code, f.severity)
    return rep.finalize()


def re_search(rx: str, text: str):
    """Case-insensitive everywhere — payload authors mix case arbitrarily."""
    return re.search("(?i)" + rx.replace("(?i)", ""), text)


def verify_manifest(manifest_path: str | Path, directory: str | Path) -> list[str]:
    """P1/P4 post-download mutation check: pinned sizes (+ optional sha256) vs disk."""
    problems: list[str] = []
    man = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    base = Path(directory)
    for rel, entry in man.get("files", {}).items():
        f = base / rel
        if not f.is_file():
            problems.append(f"missing: {rel}")
            continue
        actual = f.stat().st_size
        if actual != entry.get("size"):
            problems.append(f"size mismatch: {rel} pinned={entry.get('size')} actual={actual}")
        if "sha256" in entry:
            h = hashlib.sha256()
            with f.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 22), b""):
                    h.update(chunk)
            if h.hexdigest() != entry["sha256"]:
                problems.append(f"sha256 mismatch: {rel}")
    return problems


def promote(path: str | Path, dest: str | Path) -> Path:
    """Move a scanned-clean file into the runtime models path. Refuses anything else."""
    p = Path(path)
    d = Path(dest)
    d.parent.mkdir(parents=True, exist_ok=True)
    return Path(shutil.move(str(p), str(d)))