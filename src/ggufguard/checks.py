"""Content checks over strings extracted by the parser — threat model T2.*, T3.1.

Every check is a pure function over strings/bytes: no execution, no network.
Severity model: info < suspicious < malicious (report.py aggregates).
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata

# --- T2.1/T2.4: shell/execution patterns inside chat templates -------------------

# (code, regex, severity, human note). High-signal set runs under `lite` policy;
# the rest is `full`-only. Ordered by expected signal strength.
TEMPLATE_PATTERNS: list[tuple[str, str, str, str]] = [
    ("TP_PWSH_ENCODED", r"powershell(\.exe)?\s+[^\n]*-enc", "malicious",
     "PowerShell with -EncodedCommand — classic payload-unpack pattern (Mir2k T2.1)"),
    ("TP_PWSH", r"(?i)\bpowershell\b", "suspicious",
     "PowerShell mentioned inside template"),
    ("TP_IEX", r"(?i)\b(iex|invoke-expression)\b", "malicious",
     "Invoke-Expression executes a computed string"),
    ("TP_INVOKE_WEB", r"(?i)invoke-(webrequest|restmethod)", "malicious",
     "downloads at prompt time"),
    ("TP_SHELL_SPAWN", r"(?i)\b(bash|sh|cmd(\.exe)?)\s+-c\b", "malicious",
     "shell spawn inside template"),
    ("TP_CMD_SPAWN", r"(?i)\b(start-process|bitsadmin|msiexec|rundll32|regsvr32|certutil)\b",
     "malicious", "Windows process/aux launchers"),
    ("TP_PIPE_DL", r"(?i)\b(curl|wget|iwr)\b[^\n]*\|\s*(iex|sh|bash|powershell)", "malicious",
     "download-and-pipe-to-shell"),
    ("TP_B64_DECODE", r"(?i)\b(base64\s+-d|certutil\s+-decode|frombase64string)\b", "suspicious",
     "decoding step often used to hide payloads"),
    ("TP_SCRIPT_FILE", r"(?i)\b[\w\-.]+\.(ps1|bat|cmd|vbs|js)\b", "suspicious",
     "references a script file"),
    ("TP_URL", r"(?i)\bhttps?://", "suspicious", "template references a URL"),
    ("TP_PY_NODE", r"(?i)\b(python3?|node)\s+-[ce]\b", "suspicious", "script interpreter spawn"),
]

# --- T2.3: encoding camouflage ----------------------------------------------------

_B64_RUN = re.compile(r"[A-Za-z0-9+/=]{24,}|[A-Za-z0-9\-_=]{24,}")

def b64_blobs(text: str) -> list[tuple[int, str, bytes]]:
    """Return (offset, encoded, decoded) for base64-looking runs that actually decode."""
    out = []
    for m in _B64_RUN.finditer(text):
        s = m.group().rstrip("=")
        if len(s) % 4 == 1:
            continue  # impossible base64 length
        try:
            pad = "=" * (-len(s) % 4)
            dec = base64.b64decode(s + pad, validate=True)
        except (binascii.Error, ValueError):
            continue
        if dec and sum(32 <= b < 127 or b in (9, 10, 13) for b in dec) / len(dec) > 0.85:
            out.append((m.start(), m.group(), dec))
    return out

# --- T2.3/T3.1: invisible / homoglyph characters ----------------------------------

# Format (Cf) and line/paragraph separator (Zl/Zp) categories cover zero-width,
# soft hyphen, word joiners and bidi controls. NBSP (Zs) is deliberately not
# flagged — it is common and benign in prose.
_INVISIBLE_CATEGORIES = ("Cf", "Zl", "Zp")

def invisible_chars(text: str) -> list[tuple[int, str]]:
    """(index, U+XXXX) of invisible/format characters inside a string."""
    out = []
    for i, ch in enumerate(text):
        if unicodedata.category(ch) in _INVISIBLE_CATEGORIES:
            out.append((i, f"U+{ord(ch):04X}"))
    return out

def mixed_scripts(text: str) -> bool:
    """True if a single string mixes Latin letters with Cyrillic/Greek lookalikes."""
    scripts = set()
    for ch in text:
        if "a" <= ch <= "z" or "A" <= ch <= "Z":
            scripts.add("latin")
        elif "\u0400" <= ch <= "\u04FF":
            scripts.add("cyrillic")
        elif "\u0370" <= ch <= "\u03FF":
            scripts.add("greek")
    return len(scripts) > 1

# --- T2.6: known KV keys (everything else is flagged as unknown) ------------------

_KV_PREFIXES = ("general.", "tokenizer.", "tokenizer.ggml", "tokenizer_chatml.", "split.", " deepseek.")
_KV_EXACT = {"general.alignment", "general.name", "general.architecture", "general.file_type",
             "general.quantization_version", "general.size_label", "general.license",
             "general.basename", "general.finetune", "general.description", "general.url",
             "general.source.url", "general.source.huggingface.repository"}

def kv_key_class(key: str) -> str:
    if key in _KV_EXACT or any(key.startswith(p) for p in _KV_PREFIXES):
        return "known"
    return "unknown"