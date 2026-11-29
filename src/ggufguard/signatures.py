"""Campaign signatures — known-bad markers, loaded from JSON (threat model T4 + §6).

Schema (v1): {"schema": 1, "campaigns": [{
  "id": str, "refs": [url...], "accounts": [str...], "repos": [str...],
  "template_markers": [regex...], "tail_magic": "MZ"|null, "notes": str }]}
Signatures are advisory until verified against a real captured file; `advisory: true`
marks that. Matching never executes anything.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

SCHEMA_VERSION = 1


@dataclass(frozen=True)
class Campaign:
    id: str
    accounts: tuple[str, ...]
    repos: tuple[str, ...]
    template_markers: tuple[re.Pattern, ...]
    tail_magic: bytes | None
    advisory: bool
    refs: tuple[str, ...] = field(default_factory=tuple)


def load(paths: list[Path]) -> list[Campaign]:
    out: list[Campaign] = []
    for p in paths:
        doc = json.loads(p.read_text(encoding="utf-8"))
        if doc.get("schema") != SCHEMA_VERSION:
            raise ValueError(f"{p}: signature schema {doc.get('schema')} != {SCHEMA_VERSION}")
        for c in doc.get("campaigns", []):
            out.append(Campaign(
                id=c["id"],
                accounts=tuple(c.get("accounts", [])),
                repos=tuple(c.get("repos", [])),
                template_markers=tuple(re.compile(m, re.IGNORECASE) for m in c.get("template_markers", [])),
                tail_magic=(bytes.fromhex(c["tail_magic"]) if c.get("tail_magic") else None),
                advisory=bool(c.get("advisory", False)),
                refs=tuple(c.get("refs", [])),
            ))
    return out


def match_repo(campaigns: list[Campaign], repo: str) -> list[Campaign]:
    repo_l = repo.lower()
    return [c for c in campaigns
            if repo_l in (r.lower() for r in c.repos)
            or any(repo_l.startswith(a.lower() + "/") for a in c.accounts)]


def match_template(campaigns: list[Campaign], template: str) -> list[tuple[Campaign, str]]:
    hits = []
    for c in campaigns:
        for marker in c.template_markers:
            m = marker.search(template)
            if m:
                hits.append((c, marker.pattern))
                break
    return hits


def match_tail(campaigns: list[Campaign], tail: bytes) -> list[Campaign]:
    if not tail:
        return []
    return [c for c in campaigns if c.tail_magic and tail[: len(c.tail_magic)] == c.tail_magic]