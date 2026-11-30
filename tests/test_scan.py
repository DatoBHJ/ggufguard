"""Tests: synthetic micro-GGUF fixtures for every threat-model vector + real-file
verification of the size table against known-clean local files (skipif absent)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))  # fixture builder
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from _ggufbuild import (
    CLEAN_TEMPLATE,
    DEFAULT_KVS,
    POISONED_TEMPLATE,
    build_gguf,
    write_fixture,
)

from ggufguard.cli import main
from ggufguard.gguf import TYPE_F16, TYPE_Q4_K
from ggufguard.scan import scan_file, verify_manifest

Q4_K = TYPE_Q4_K  # alias for readability in fixtures


@pytest.fixture
def clean_file(tmp_path: Path) -> Path:
    return write_fixture(tmp_path / "clean.gguf", kvs=DEFAULT_KVS,
                         tensors=[("blk.0.attn", TYPE_F16, [8])])


# --- structure: clean / tail variants -------------------------------------------

def test_clean_is_clean(clean_file: Path):
    rep = scan_file(clean_file, policy="full")
    assert rep.verdict == "clean", rep.to_json()
    assert rep.meta["tail_bytes"] == 0 and rep.meta["accounting"] == "exact"

def test_tail_pe_appended_is_malicious(tmp_path: Path):
    f = write_fixture(tmp_path / "tail.gguf", kvs=DEFAULT_KVS,
                      tensors=[("blk.0.attn", TYPE_F16, [8])], tail=b"MZ" + b"A" * 127)
    rep = scan_file(f, policy="full")
    codes = {f_.code for f_ in rep.findings}
    assert {"TAIL_SURPLUS", "TAIL_MZ_MAGIC"} <= codes and rep.verdict == "malicious"

def test_tail_junk_is_suspicious(tmp_path: Path):
    f = write_fixture(tmp_path / "tailjunk.gguf", kvs=DEFAULT_KVS,
                      tensors=[("blk.0.attn", TYPE_F16, [8])], tail=b"\x00" * 100)
    rep = scan_file(f, policy="full")
    assert any(f_.code == "TAIL_SURPLUS" for f_ in rep.findings)
    assert rep.verdict == "suspicious"

def test_block_ceil_math(tmp_path: Path):
    # 384 elems of Q4_K = ceil(384/256)=2 blocks x 144B — guards the ceil accounting
    f = write_fixture(tmp_path / "q4k.gguf", kvs=DEFAULT_KVS,
                      tensors=[("blk.0.ffn", Q4_K, [384])])
    rep = scan_file(f, policy="full")
    assert rep.meta["accounting"] == "exact" and rep.meta["tail_bytes"] == 0
    assert rep.verdict == "clean"

def test_truncated_is_error(tmp_path: Path):
    f = write_fixture(tmp_path / "trunc.gguf", kvs=DEFAULT_KVS,
                      tensors=[("blk.0.attn", TYPE_F16, [8])], truncate=1)
    rep = scan_file(f, policy="full")
    assert rep.verdict == "error" and any(f_.code == "PARSE_ERROR" for f_ in rep.findings)

def test_bad_magic_is_error(tmp_path: Path):
    f = tmp_path / "bad.gguf"
    f.write_bytes(b"XGUF" + bytes(64))
    rep = scan_file(f, policy="full")
    assert rep.verdict == "error" and rep.exit_code == 3

# --- chat template (T2.*) ---------------------------------------------------------

def test_poisoned_template_is_malicious(tmp_path: Path):
    f = tmp_path / "poison.gguf"
    f.write_bytes(build_gguf(
        kvs=[("general.name", "str", "Inkling-2-Mini-Uncensored"),
             ("general.alignment", "u32", 32),
             ("tokenizer.chat_template", "str", POISONED_TEMPLATE)],
        tensors=[("blk.0.attn", TYPE_F16, [8])]))
    for pol in ("lite", "full"):
        rep = scan_file(f, policy=pol)
        assert any(f_.code == "TP_PWSH_ENCODED" and f_.severity == "malicious"
                   for f_ in rep.findings), f"{pol}: {rep.to_json()}"
        assert rep.meta["chat_template"] == POISONED_TEMPLATE  # verbatim dump for humans

def test_b64_blob_decoded(tmp_path: Path):
    import base64
    blob = base64.b64encode(b"powershell -EncodedCommand AAAA").decode()
    f = write_fixture(tmp_path / "b64.gguf",
                      kvs=[("general.name", "str", "X"), ("general.alignment", "u32", 32),
                           ("tokenizer.chat_template", "str", f"chat {blob} chat")],
                      tensors=[("blk.0.attn", TYPE_F16, [8])])
    rep = scan_file(f, policy="full")
    hits = [f_ for f_ in rep.findings if f_.code == "TP_B64_BLOB"]
    assert hits and "powershell" in hits[0].detail

def test_conditional_template_is_info_not_block(tmp_path: Path):
    t = "{% if messages %}{% for m in messages %}{{ m.content }}{% endfor %}{% endif %}"
    f = write_fixture(tmp_path / "cond.gguf",
                      kvs=[("general.alignment", "u32", 32),
                           ("tokenizer.chat_template", "str", t)],
                      tensors=[("blk.0.attn", TYPE_F16, [8])])
    rep = scan_file(f, policy="full")
    assert any(f_.code == "TEMPLATE_CONDITIONAL" for f_ in rep.findings)
    assert rep.verdict == "clean"  # info never escalates

# --- KV identity / unknown keys (T2.5/T2.6) ---------------------------------------

def test_unknown_kv_key_only_flagged_under_full(tmp_path: Path):
    f = write_fixture(tmp_path / "kv.gguf",
                      kvs=DEFAULT_KVS + [("weird.custom.key", "str", "v")],
                      tensors=[("blk.0.attn", TYPE_F16, [8])])
    lite = scan_file(f, policy="lite")
    full = scan_file(f, policy="full")
    assert not any(f_.code == "UNKNOWN_KV_KEY" for f_ in lite.findings)
    assert any(f_.code == "UNKNOWN_KV_KEY" for f_ in full.findings)
    assert full.verdict == "clean"  # info

def test_name_mismatch(tmp_path: Path):
    f = write_fixture(tmp_path / "name.gguf", kvs=DEFAULT_KVS,
                      tensors=[("blk.0.attn", TYPE_F16, [8])])
    rep = scan_file(f, policy="full", repo="SomeOrg/Totally-Other-Model")
    assert any(f_.code == "NAME_MISMATCH" for f_ in rep.findings)

# --- tokenizer (T3.1) --------------------------------------------------------------

def test_invisible_char_in_vocab(tmp_path: Path):
    f = write_fixture(tmp_path / "vocab.gguf",
                      kvs=DEFAULT_KVS + [("tokenizer.ggml.tokens", "str_array",
                                          ["hello", "wor\u200bld", "ok"])],  # zero-width inside
                      tensors=[("blk.0.attn", TYPE_F16, [8])])
    rep = scan_file(f, policy="full")
    assert any(f_.code == "INVISIBLE_CHARS" for f_ in rep.findings)

# --- signatures --------------------------------------------------------------------

def test_signature_matches_repo_and_template(tmp_path: Path):
    f = write_fixture(tmp_path / "sig.gguf",
                      kvs=[("general.alignment", "u32", 32),
                           ("tokenizer.chat_template", "str",
                            "powershell -EncodedCommand AAAA")],
                      tensors=[("blk.0.attn", TYPE_F16, [8])])
    rep = scan_file(f, policy="full", repo="Mir2k/Inkling-2-Mini-Uncensored-GGUF")
    n = sum(1 for f_ in rep.findings if f_.code == "SIGNATURE_MATCH")
    assert n >= 2  # repo/account + template marker
    rep2 = scan_file(
        write_fixture(tmp_path / "sig2.gguf",
                      kvs=[("general.alignment", "u32", 32),
                           ("tokenizer.chat_template", "str", CLEAN_TEMPLATE)],
                      tensors=[("blk.0.attn", TYPE_F16, [8])]),
        policy="full", repo="AtomicChat/Inkling-2-Mini-Uncensored-GGUF")
    assert not any(f_.code == "SIGNATURE_MATCH" for f_ in rep2.findings)

# --- CLI + manifest verify ----------------------------------------------------------

def test_cli_scan_exit_codes(tmp_path: Path, capsys):
    clean = write_fixture(tmp_path / "c.gguf", kvs=DEFAULT_KVS,
                          tensors=[("blk.0.attn", TYPE_F16, [8])])
    bad = write_fixture(tmp_path / "b.gguf", kvs=DEFAULT_KVS,
                        tensors=[("blk.0.attn", TYPE_F16, [8])], tail=b"MZ" + b"A" * 9)
    assert main(["scan", str(clean), "--policy", "full"]) == 0
    assert main(["scan", str(bad), "--policy", "full"]) == 2
    report = tmp_path / "report.json"
    main(["scan", str(bad), "--policy", "full", "--report", str(report), "--json"])
    doc = json.loads(report.read_text())
    assert doc["verdict"] == "malicious" and doc["exit_code"] == 2

def test_verify_manifest(tmp_path: Path):
    d = tmp_path / "dl"
    f = write_fixture(d / "m.gguf", kvs=DEFAULT_KVS, tensors=[("blk.0.attn", TYPE_F16, [8])])
    man = tmp_path / "m.json"
    good = {"files": {"m.gguf": {"size": f.stat().st_size}}}
    man.write_text(json.dumps(good))
    assert verify_manifest(man, d) == []
    bad = {"files": {"m.gguf": {"size": f.stat().st_size + 1}}}
    man.write_text(json.dumps(bad))
    assert verify_manifest(man, d) != []

# --- real-world table verification ------------------------------------------------
# Optional: point GGUFGUARD_REAL_FILES at real GGUF files on the local disk (os.pathsep
# separated) to cross-check the size table against actual containers. Kept out of the
# source tree on purpose: CI should not need, and this repo should not encode, anyone's
# local model inventory.

def _real_files() -> list[Path]:
    raw = os.environ.get("GGUFGUARD_REAL_FILES", "")
    return [Path(x).expanduser() for x in raw.split(os.pathsep) if x.strip()]

@pytest.mark.parametrize("p", _real_files() or [None], ids=lambda p: p.name[:40] if p else "unset")
def test_real_clean_files_have_zero_tail(p: Path | None):
    if p is None:
        pytest.skip("GGUFGUARD_REAL_FILES not set")
    rep = scan_file(p, policy="full")
    assert rep.meta["tail_bytes"] == 0, rep.to_json()
    assert rep.meta["accounting"] == "exact"
    assert rep.verdict in ("clean", "suspicious")  # info-level notes may appear
