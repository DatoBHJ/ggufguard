"""Policy presets: one engine, two routing levels (threat model §4, decision D21).

`lite` matches docs/10 §1.5 / D21 (uncensored·new·unknown-uploader repos get scanned).
The scanner's byte-accounting is identical under both presets — only pattern breadth
and finding thresholds differ.
"""

from __future__ import annotations

from dataclasses import dataclass

PRESETS = ("lite", "full")

# under lite: only these finding codes can escalate beyond `info`
LITE_PASSTHROUGH = {
    "TAIL_SURPLUS", "TAIL_MZ_MAGIC", "SIGNATURE_MATCH",
    "TP_PWSH_ENCODED", "TP_IEX", "TP_INVOKE_WEB", "TP_SHELL_SPAWN",
    "TP_CMD_SPAWN", "TP_PIPE_DL", "TP_B64_DECODE", "INVISIBLE_CHARS",
    "PARSE_ERROR", "NAME_MISMATCH",
}


@dataclass(frozen=True)
class Policy:
    name: str
    scan_all_patterns: bool
    flag_unknown_kv: bool
    flag_mixed_scripts: bool

    @staticmethod
    def get(name: str) -> Policy:
        if name == "lite":
            return Policy(name="lite", scan_all_patterns=False, flag_unknown_kv=False,
                          flag_mixed_scripts=False)
        if name == "full":
            return Policy(name="full", scan_all_patterns=True, flag_unknown_kv=True,
                          flag_mixed_scripts=True)
        raise ValueError(f"unknown policy {name!r} (choose from {PRESETS})")

    def admits(self, finding_code: str, severity: str) -> str:
        """Map a raw finding to the severity it gets under this preset. `lite` keeps only
        high-signal findings at their severity; everything else degrades to info."""
        if self.name == "full":
            return severity
        if severity == "info":
            return "info"
        return severity if finding_code in LITE_PASSTHROUGH else "info"