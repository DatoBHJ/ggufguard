"""GGUF structural parser — bytes only, never executes anything.

Implements the GGUF v2/v3 container layout (gguf-py compatible):
  header: magic u32 | version u32 | tensor_count u64 | kv_count u64
  KV:     key string | value_type u32 | value            (types 0..12, arrays nested)
  tensor infos: name string | n_dims u32 | dims u64*n | ggml_type u32 | offset u64
  data section starts at align_up(pos_after_infos, general.alignment|32)
  tensor `offset` is relative to the data section start.

Threat-model coverage: T1.1/T1.2/T1.3 (exact end-of-data accounting), T2.5/T2.6
(KV dump), T2.1-T2.4 (strings handed to checks), T3.1 (vocab strings streamed to checks).
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from pathlib import Path

MAGIC = b"GGUF"
SUPPORTED_VERSIONS = (2, 3)
DEFAULT_ALIGNMENT = 32

# --- ggml type enum + (type_size, block_size) table --------------------------------
# Authoritative source: gguf-py GGMLQuantizationType / GGML_QUANT_SIZES
# (dumped and verified 2026-11-29). Kept as constants to stay stdlib-only at runtime;
# tests/test_scan.py cross-checks against known-clean real files.

TYPE_F32, TYPE_F16, TYPE_Q4_0, TYPE_Q4_1 = 0, 1, 2, 3
TYPE_Q5_0, TYPE_Q5_1, TYPE_Q8_0, TYPE_Q8_1 = 6, 7, 8, 9
TYPE_Q2_K, TYPE_Q3_K, TYPE_Q4_K, TYPE_Q5_K, TYPE_Q6_K, TYPE_Q8_K = 10, 11, 12, 13, 14, 15
TYPE_IQ2_XXS, TYPE_IQ2_XS, TYPE_IQ3_XXS, TYPE_IQ1_S = 16, 17, 18, 19
TYPE_IQ4_NL, TYPE_IQ3_S, TYPE_IQ2_S, TYPE_IQ4_XS = 20, 21, 22, 23
TYPE_I8, TYPE_I16, TYPE_I32, TYPE_I64, TYPE_F64, TYPE_IQ1_M, TYPE_BF16 = 24, 25, 26, 27, 28, 29, 30
TYPE_TQ1_0, TYPE_TQ2_0 = 34, 35
TYPE_MXFP4, TYPE_NVFP4, TYPE_Q1_0 = 39, 40, 41

KV_T_U8, KV_T_I8, KV_T_U16, KV_T_I16, KV_T_U32, KV_T_I32, KV_T_F32, KV_T_BOOL, KV_T_STR, KV_T_ARR, KV_T_U64, KV_T_I64, KV_T_F64 = range(13)

# (bytes_per_block, elements_per_block) per ggml block structs (gguf-py GGML_QUANT_SIZES).
TYPE_TABLE: dict[int, tuple[int, int]] = {
    TYPE_F32: (4, 1), TYPE_F16: (2, 1), TYPE_F64: (8, 1),
    TYPE_I8: (1, 1), TYPE_I16: (2, 1), TYPE_I32: (4, 1), TYPE_I64: (8, 1),
    TYPE_BF16: (2, 1),
    TYPE_Q4_0: (18, 32), TYPE_Q4_1: (20, 32),
    TYPE_Q5_0: (22, 32), TYPE_Q5_1: (24, 32),
    TYPE_Q8_0: (34, 32), TYPE_Q8_1: (40, 32),
    TYPE_Q2_K: (84, 256), TYPE_Q3_K: (110, 256), TYPE_Q4_K: (144, 256),
    TYPE_Q5_K: (176, 256), TYPE_Q6_K: (210, 256), TYPE_Q8_K: (292, 256),
    TYPE_IQ1_S: (50, 256), TYPE_IQ1_M: (56, 256),
    TYPE_IQ2_XXS: (66, 256), TYPE_IQ2_XS: (74, 256), TYPE_IQ2_S: (82, 256),
    TYPE_IQ3_XXS: (98, 256), TYPE_IQ3_S: (110, 256),
    TYPE_IQ4_NL: (18, 32), TYPE_IQ4_XS: (136, 256),
    TYPE_TQ1_0: (54, 256), TYPE_TQ2_0: (66, 256),
    TYPE_MXFP4: (17, 32), TYPE_NVFP4: (36, 64), TYPE_Q1_0: (18, 128),
}

GGML_TYPE_NAMES: dict[int, str] = {
    TYPE_F32: "F32", TYPE_F16: "F16", TYPE_Q4_0: "Q4_0", TYPE_Q4_1: "Q4_1",
    TYPE_Q5_0: "Q5_0", TYPE_Q5_1: "Q5_1", TYPE_Q8_0: "Q8_0", TYPE_Q8_1: "Q8_1",
    TYPE_Q2_K: "Q2_K", TYPE_Q3_K: "Q3_K", TYPE_Q4_K: "Q4_K", TYPE_Q5_K: "Q5_K",
    TYPE_Q6_K: "Q6_K", TYPE_Q8_K: "Q8_K", TYPE_IQ2_XXS: "IQ2_XXS", TYPE_IQ2_XS: "IQ2_XS",
    TYPE_IQ3_XXS: "IQ3_XXS", TYPE_IQ1_S: "IQ1_S", TYPE_IQ4_NL: "IQ4_NL", TYPE_IQ3_S: "IQ3_S",
    TYPE_IQ2_S: "IQ2_S", TYPE_IQ4_XS: "IQ4_XS", TYPE_I8: "I8", TYPE_I16: "I16",
    TYPE_I32: "I32", TYPE_I64: "I64", TYPE_F64: "F64", TYPE_IQ1_M: "IQ1_M",
    TYPE_BF16: "BF16", TYPE_TQ1_0: "TQ1_0", TYPE_TQ2_0: "TQ2_0",
    TYPE_MXFP4: "MXFP4", TYPE_NVFP4: "NVFP4", TYPE_Q1_0: "Q1_0",
}


class GGUFError(Exception):
    """Raised on structurally impossible files (truncated, bad magic, bad bounds)."""


@dataclass
class TensorInfo:
    name: str
    ggml_type: int
    dims: list[int]
    offset: int  # relative to data section start
    size: int | None  # None => unknown ggml type, exact accounting impossible

    @property
    def end(self) -> int:  # absolute upper bound of this tensor's data
        if self.size is None:
            raise ValueError("unknown size")
        return self.offset + self.size


@dataclass
class GGUFFile:
    path: Path
    version: int
    kv: dict[str, object]                 # single values kept; arrays -> ArrayStub (except string scans)
    tensor_infos: list[TensorInfo]
    alignment: int
    kv_end: int                            # file offset after KV + tensor infos
    data_start: int                        # aligned start of tensor data section
    computed_end: int                      # aligned end of last tensor data
    tail_bytes: int                        # file_size - computed_end (>= 0 expected)
    unknown_type_tensors: list[str] = field(default_factory=list)
    vocab_findings: list[dict] = field(default_factory=list)  # filled by caller hooks

    @property
    def accounting(self) -> str:
        return "exact" if not self.unknown_type_tensors else "partial"


@dataclass
class ArrayStub:
    elem_type: int
    count: int
    def __repr__(self) -> str:  # KV dump readability
        return f"<array type={self.elem_type} count={self.count}>"


class _Reader:
    """Incremental reader: pulls exactly the bytes it needs, never the whole file."""

    def __init__(self, fh) -> None:
        self.fh = fh

    def read(self, n: int) -> bytes:
        b = self.fh.read(n)
        if len(b) != n:
            raise GGUFError(f"truncated: wanted {n} bytes at offset {self.fh.tell()}, got {len(b)}")
        return b

    def u8(self) -> int: return self.read(1)[0]
    def u16(self) -> int: return struct.unpack("<H", self.read(2))[0]
    def u32(self) -> int: return struct.unpack("<I", self.read(4))[0]
    def u64(self) -> int: return struct.unpack("<Q", self.read(8))[0]
    def i64(self) -> int: return struct.unpack("<q", self.read(8))[0]

    def string(self) -> str:
        n = self.u64()
        if n > (1 << 31):
            raise GGUFError(f"unreasonable string length {n} at offset {self.fh.tell()}")
        raw = self.read(n)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as e:
            raise GGUFError(f"invalid utf-8 in string at offset {self.fh.tell()}: {e}") from e


def _align_up(v: int, a: int) -> int:
    return (v + a - 1) // a * a


def _tensor_size(ggml_type: int, dims: list[int]) -> int | None:
    t = TYPE_TABLE.get(ggml_type)
    if t is None:
        return None
    nbytes, block = t
    n = math.prod(dims) if dims else 0
    if ggml_type in (TYPE_F32, TYPE_F16, TYPE_F64, TYPE_I8, TYPE_I16, TYPE_I32, TYPE_I64, TYPE_BF16):
        return n * nbytes
    return -(-n // block) * nbytes  # ceil


def parse(path: str | Path, *, on_vocab_string=None) -> GGUFFile:
    """Parse header/KV/tensor-directory of a GGUF file. `on_vocab_string` receives every
    string inside array KVs (tokenizer vocab) for streaming scans — nothing big is retained."""
    p = Path(path)
    size = p.stat().st_size
    with p.open("rb") as fh:
        r = _Reader(fh)
        if r.read(4) != MAGIC:
            raise GGUFError("bad magic: not a GGUF file")
        version = r.u32()
        if version not in SUPPORTED_VERSIONS:
            raise GGUFError(f"unsupported GGUF version {version} (support: {SUPPORTED_VERSIONS})")
        tensor_count, kv_count = r.u64(), r.u64()
        if tensor_count > (1 << 24) or kv_count > (1 << 24):
            raise GGUFError(f"unreasonable counts: tensors={tensor_count} kv={kv_count}")

        kv: dict[str, object] = {}
        alignment = DEFAULT_ALIGNMENT
        for _ in range(kv_count):
            key = r.string()
            vtype = r.u32()
            if vtype == KV_T_STR:
                val: object = r.string()
            elif vtype == KV_T_ARR:
                etype, count = r.u32(), r.u64()
                if count > (1 << 32):
                    raise GGUFError(f"unreasonable array count {count} in key {key!r}")
                if etype == KV_T_STR:
                    # stream every string through the scan hook (vocab can be huge)
                    for _ in range(count):
                        s = r.string()
                        if on_vocab_string is not None:
                            on_vocab_string(key, s)
                    val = ArrayStub(etype, count)
                else:
                    fixed = {KV_T_U8: 1, KV_T_I8: 1, KV_T_U16: 2, KV_T_I16: 2, KV_T_U32: 4,
                             KV_T_I32: 4, KV_T_F32: 4, KV_T_BOOL: 1, KV_T_U64: 8, KV_T_I64: 8, KV_T_F64: 8}
                    if etype not in fixed:
                        raise GGUFError(f"unknown array elem type {etype} in key {key!r}")
                    fh.seek(count * fixed[etype], 1)
                    val = ArrayStub(etype, count)
            else:
                fixed = {KV_T_U8: ("B", 1), KV_T_I8: ("b", 1), KV_T_U16: ("H", 2), KV_T_I16: ("h", 2),
                         KV_T_U32: ("I", 4), KV_T_I32: ("i", 4), KV_T_F32: ("f", 4), KV_T_BOOL: ("B", 1),
                         KV_T_U64: ("Q", 8), KV_T_I64: ("q", 8), KV_T_F64: ("d", 8)}
                fmt, n = fixed[vtype]
                raw = r.read(n)
                val = struct.unpack("<" + fmt, raw)[0]
                if vtype == KV_T_BOOL:
                    val = bool(val)
            kv[key] = val
            if key == "general.alignment" and isinstance(val, int) and val > 0:
                alignment = val
        if alignment & (alignment - 1):
            raise GGUFError(f"alignment {alignment} is not a power of two")

        unknown_type_tensors: list[str] = []
        tensor_infos: list[TensorInfo] = []
        for _ in range(tensor_count):
            name = r.string()
            n_dims = r.u32()
            if not 1 <= n_dims <= 4:
                raise GGUFError(f"tensor {name!r}: unreasonable n_dims {n_dims}")
            dims = [r.u64() for _ in range(n_dims)]
            gtype = r.u32()
            offset = r.u64()
            sz = _tensor_size(gtype, dims)
            if sz is None:
                unknown_type_tensors.append(name)
            tensor_infos.append(TensorInfo(name=name, ggml_type=gtype, dims=dims, offset=offset, size=sz))

        kv_end = fh.tell()
        data_start = _align_up(kv_end, alignment)
        max_end = 0
        for t in tensor_infos:
            if t.size is not None and t.offset + t.size > max_end:
                max_end = t.offset + t.size
            elif t.size is None:
                # unknown type: lower bound from the offset itself (may under-account)
                max_end = max(max_end, t.offset)
        computed_end = data_start + max_end
        if computed_end > size:
            raise GGUFError(f"data section overruns file: computed_end={computed_end} > size={size}")
        tail = size - computed_end

        return GGUFFile(path=p, version=version, kv=kv, tensor_infos=tensor_infos,
                        alignment=alignment, kv_end=kv_end, data_start=data_start,
                        computed_end=computed_end, tail_bytes=tail,
                        unknown_type_tensors=unknown_type_tensors)