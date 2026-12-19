"""Rebuild rollback.dfp or threshold_3200_12000.dfp for DeathAdder V4 Pro (00BE) Suit2FWData.

Python 3.8+, standard library only. Never runs or flashes an updater.
Format DFP1 mirrors VFP1: <4s magic="DFP1"><u32 src_len><u32 dst_len><32B src_sha256><32B dst_sha256><ops>.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
from pathlib import Path

HDR = struct.Struct("<4sII32s32s")


def delta(src: bytes, dst: bytes) -> bytes:
    index = {src[i:i + 16]: i for i in range(0, len(src) - 15, 8)}
    buf = bytearray(HDR.pack(b"DFP1", len(src), len(dst), hashlib.sha256(src).digest(), hashlib.sha256(dst).digest()))
    pos = anchor = 0

    def literal(end: int) -> None:
        if end > anchor:
            buf.extend(struct.pack("<cI", b"A", end - anchor))
            buf.extend(dst[anchor:end])

    while pos + 16 <= len(dst):
        off = index.get(dst[pos:pos + 16])
        if off is None:
            pos += 1
            continue
        while pos > anchor and off and src[off - 1] == dst[pos - 1]:
            off -= 1
            pos -= 1
        literal(pos)
        limit = min(len(src) - off, len(dst) - pos)
        n = 16
        for step in (4096, 128, 1):
            while n + step <= limit and src[off + n:off + n + step] == dst[pos + n:pos + n + step]:
                n += step
        buf.extend(struct.pack("<cII", b"C", n, off))
        pos += n
        anchor = pos
    literal(len(dst))
    return bytes(buf)


def apply_dfp(src: bytes, patch: bytes) -> bytes:
    if len(patch) < HDR.size:
        raise ValueError("DFP1 patch truncated header")
    magic, slen, dlen, s_sha, d_sha = HDR.unpack_from(patch, 0)
    if magic != b"DFP1":
        raise ValueError(f"Invalid DFP1 magic: {magic!r}")
    if slen != len(src) or s_sha != hashlib.sha256(src).digest():
        raise ValueError("DFP1 source length or SHA-256 mismatch")
    out = bytearray()
    pos = HDR.size
    while pos < len(patch):
        op = patch[pos:pos + 1]
        pos += 1
        if op == b"C":
            if pos + 8 > len(patch):
                raise ValueError("DFP1 truncated C op")
            n, off = struct.unpack_from("<II", patch, pos)
            pos += 8
            if n == 0 or off + n > len(src) or len(out) + n > dlen:
                raise ValueError("DFP1 invalid copy window")
            out.extend(src[off:off + n])
        elif op == b"A":
            if pos + 4 > len(patch):
                raise ValueError("DFP1 truncated A op")
            (n,) = struct.unpack_from("<I", patch, pos)
            pos += 4
            if n == 0 or pos + n > len(patch) or len(out) + n > dlen:
                raise ValueError("DFP1 invalid literal window")
            out.extend(patch[pos:pos + n])
            pos += n
        else:
            raise ValueError(f"DFP1 unknown op: {op!r}")
    result = bytes(out)
    if len(result) != dlen or hashlib.sha256(result).digest() != d_sha:
        raise ValueError("DFP1 output length or SHA-256 mismatch")
    return result


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path)
    ap.add_argument("target", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    if args.output.exists() and not args.force:
        raise SystemExit(f"Output already exists (use --force): {args.output}")
    src = args.source.read_bytes()
    dst = args.target.read_bytes()
    blob = delta(src, dst)
    rebuilt = apply_dfp(src, blob)
    if rebuilt != dst:
        raise SystemExit("DFP1 roundtrip mismatch")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    tmp = args.output.with_name(f".{args.output.name}.{os.getpid()}.tmp")
    tmp.write_bytes(blob)
    os.replace(tmp, args.output)
    print(f"{args.output.name}  {len(blob)} B  {hashlib.sha256(blob).hexdigest()}")


if __name__ == "__main__":
    main()
