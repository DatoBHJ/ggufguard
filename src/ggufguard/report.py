"""Findings, verdicts, exit codes — the fail-closed contract (threat model §5)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field

SEV_ORDER = {"clean": -1, "info": 0, "suspicious": 1, "malicious": 2, "error": 3}
BLOCKING = ("suspicious", "malicious", "error")  # info never escalates a verdict
EXIT_CODES = {"clean": 0, "suspicious": 1, "malicious": 2, "error": 3}


@dataclass
class Finding:
    code: str
    severity: str  # info | suspicious | malicious | error
    detail: str
    where: str = ""  # file, KV key, tensor name, byte offset...

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Report:
    file: str
    policy: str
    verdict: str = "clean"
    findings: list[Finding] = field(default_factory=list)
    meta: dict = field(default_factory=dict)

    def add(self, code: str, severity: str, detail: str, where: str = "") -> None:
        self.findings.append(Finding(code=code, severity=severity, detail=detail, where=where))

    def finalize(self) -> Report:
        # verdict escalates on suspicious/malicious/error only — info never blocks
        worst = "clean"
        for f in self.findings:
            if f.severity in BLOCKING and SEV_ORDER[f.severity] > SEV_ORDER[worst]:
                worst = f.severity
        self.verdict = worst
        return self

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.verdict]

    def to_json(self) -> str:
        return json.dumps({
            "ggufguard": "v1", "file": self.file, "policy": self.policy,
            "verdict": self.verdict, "exit_code": self.exit_code,
            "findings": [f.to_dict() for f in self.findings], "meta": self.meta,
        }, ensure_ascii=False, indent=2)

    def summary_line(self) -> str:
        n = len(self.findings)
        sev = ",".join(sorted({f.severity for f in self.findings})) or "-"
        return f"{self.verdict.upper():10s} {self.file}  findings={n} [{sev}] policy={self.policy}"