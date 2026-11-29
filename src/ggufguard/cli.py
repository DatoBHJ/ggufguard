"""CLI — `ggufguard scan|verify|promote|update-sigs` (workflow doc §2)."""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from .policy import PRESETS
from .report import EXIT_CODES
from .scan import promote, scan_file, verify_manifest


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="ggufguard",
        description="Static security scanner for GGUF model files. Parses bytes, never executes.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a GGUF file or every *.gguf under a directory")
    s.add_argument("path")
    s.add_argument("--policy", choices=PRESETS, default="lite")
    s.add_argument("--repo", default=None,
                   help="hf repo id (org/name) the file came from — enables identity + campaign checks")
    s.add_argument("--sig-dir", default=None, help="extra signature directory (JSON files)")
    s.add_argument("--report", default=None, help="write JSON report to this path")
    s.add_argument("--json", action="store_true", help="print JSON report to stdout instead of summary")
    s.add_argument("--fail-fast", action="store_true", help="stop directory walk at first non-clean")

    v = sub.add_parser("verify", help="re-check files against a pinned manifest")
    v.add_argument("manifest")
    v.add_argument("directory")

    p = sub.add_parser("promote", help="move a scanned-clean file into the runtime models path")
    p.add_argument("path")
    p.add_argument("--dest", required=True)

    u = sub.add_parser("update-sigs", help="download a signature file (hash-pinned, never executes)")
    u.add_argument("url")
    u.add_argument("--out", required=True)
    u.add_argument("--sha256", required=True, help="expected sha256 of the downloaded JSON")
    return ap


def _cmd_scan(args: argparse.Namespace) -> int:
    pol = args.policy
    path = Path(args.path)
    files = sorted(path.rglob("*.gguf")) if path.is_dir() else [path]
    if not files:
        print(f"no .gguf files under {path}", file=sys.stderr)
        return EXIT_CODES["clean"]
    worst = 0
    for f in files:
        rep = scan_file(f, policy=pol, repo=args.repo, sig_dir=args.sig_dir)
        if args.json:
            print(rep.to_json())
        else:
            print(rep.summary_line())
            for fd in rep.findings:
                print(f"  [{fd.severity}] {fd.code} {fd.where}: {fd.detail}")
            if "chat_template" in rep.meta:
                print("  --- chat_template (verbatim) ---")
                print(rep.meta["chat_template"])
        if args.report:
            Path(args.report).write_text(rep.to_json(), encoding="utf-8")
        worst = max(worst, rep.exit_code)
        if args.fail_fast and worst != 0:
            break
    return worst


def _cmd_verify(args: argparse.Namespace) -> int:
    problems = verify_manifest(args.manifest, args.directory)
    if problems:
        for p in problems:
            print(f"MISMATCH {p}", file=sys.stderr)
        return 2
    print("verify: all pinned files match")
    return 0


def _cmd_promote(args: argparse.Namespace) -> int:
    rep = scan_file(args.path, policy="full")  # promotion always full-scans
    if rep.verdict != "clean":
        print(rep.summary_line(), file=sys.stderr)
        for fd in rep.findings:
            print(f"  [{fd.severity}] {fd.code}: {fd.detail}", file=sys.stderr)
        return rep.exit_code
    dest = promote(args.path, args.dest)
    print(f"promoted → {dest}")
    return 0


def _cmd_update_sigs(args: argparse.Namespace) -> int:
    import urllib.request
    req = urllib.request.Request(args.url, headers={"User-Agent": "ggufguard/0.1"})
    data = urllib.request.urlopen(req, timeout=60).read()
    if hashlib.sha256(data).hexdigest() != args.sha256:
        print("sha256 mismatch — refusing to install signature file", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    print(f"signatures written: {out} ({len(data)} bytes)")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    handlers = {"scan": _cmd_scan, "verify": _cmd_verify,
                "promote": _cmd_promote, "update-sigs": _cmd_update_sigs}
    return handlers[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())