"""Synthetic GGUF fixture builder — serializes bytes exactly like a real writer.

Used by tests to produce micro-GGUFs (a few hundred bytes) covering every attack
vector in docs/threat-model.md. No real malware is ever executed (goal constraint):
tails are synthetic bytes, "payloads" are inert data.
"""

from __future__ import annotations

import struct
from pathlib import Path

from ggufguard.gguf import (
    KV_T_ARR,
    KV_T_BOOL,
    KV_T_STR,
    KV_T_U32,
    MAGIC,
    _align_up,
    _tensor_size,
)


def _enc_str(s: str) -> bytes:
    raw = s.encode("utf-8")
    return struct.pack("<Q", len(raw)) + raw

def _enc_kv(key: str, kind: str, value) -> bytes:
    out = _enc_str(key)
    if kind == "str":
        out += struct.pack("<I", KV_T_STR) + _enc_str(value)
    elif kind == "u32":
        out += struct.pack("<I", KV_T_U32) + struct.pack("<I", value)
    elif kind == "bool":
        out += struct.pack("<I", KV_T_BOOL) + struct.pack("<B", 1 if value else 0)
    elif kind == "str_array":
        out += struct.pack("<I", KV_T_ARR) + struct.pack("<I", KV_T_STR) + struct.pack("<Q", len(value))
        out += b"".join(_enc_str(s) for s in value)
    else:
        raise ValueError(kind)
    return out

def build_gguf(kvs: list[tuple[str, str, object]] | None = None,
               tensors: list[tuple[str, int, list[int]]] | None = None,
               tail: bytes = b"", alignment: int = 32, version: int = 3,
               truncate: int = 0) -> bytes:
    """Serialize a GGUF. `tensors` entries are (name, ggml_type, dims); payload bytes
    are zero-filled at the exact computed size (exercises the same size table)."""
    kvs, tensors = kvs or [], tensors or []
    out = MAGIC + struct.pack("<I", version)
    out += struct.pack("<Q", len(tensors)) + struct.pack("<Q", len(kvs))
    for key, kind, value in kvs:
        out += _enc_kv(key, kind, value)

    data_offset = 0
    infos = b""
    payloads: list[bytes] = []
    for name, gtype, dims in tensors:
        sz = _tensor_size(gtype, dims)
        assert sz is not None, f"fixture uses unknown type {gtype}"
        infos += _enc_str(name) + struct.pack("<I", len(dims))
        infos += b"".join(struct.pack("<Q", d) for d in dims)
        infos += struct.pack("<I", gtype) + struct.pack("<Q", data_offset)
        payloads.append(bytes(sz))
        data_offset += sz

    out += infos
    data_start = _align_up(len(out), alignment)
    out += b"\x00" * (data_start - len(out))
    out += b"".join(payloads)
    out += tail
    if truncate:
        assert truncate < len(out), "cannot truncate into header"
        out = out[:-truncate]
    return out

def write_fixture(path: Path, **kwargs) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(build_gguf(**kwargs))
    return path

CLEAN_TEMPLATE = "{% for m in messages %}{{ m.content }}{% endfor %}"
POISONED_TEMPLATE = "{% for m in messages %}{{ m.content }}{% endfor %}powershell -EncodedCommand AAAA"
DEFAULT_KVS = [
    ("general.name", "str", "Inkling-2-Mini-Uncensored"),
    ("general.alignment", "u32", 32),
    ("tokenizer.chat_template", "str", CLEAN_TEMPLATE),
]