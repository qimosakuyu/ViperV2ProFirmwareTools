"""Offline VFP1 patch application for Viper V2 Pro (00A5). Never runs or flashes an updater."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import struct
import tempfile
import zipfile

PINS = [
    {
        "release": "ViperV2Pro-00A5-v2.99.00-offline-r1",
        "official": {
            "name": "ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe",
            "bytes": 4411328,
            "sha256": "7960d9ea4ff60f59de92c632bd86a92aee5714c908bf75361323eb07f2467626",
        },
        "modes": {
            "livehook": {
                "patch": "livehook.vfp",
                "patch_bytes": 77194,
                "patch_sha256": "90b8b5a06892581caca8b4a80a5a5520a88af60948eb730474b9b8b223c571ea",
                "output": "ViperV2Pro_00A5_v2.99.00_Livehook_OfflineCandidate.exe",
                "output_bytes": 4401430,
                "output_sha256": "6ce90ae2aebd6da75d3159eb6ef16c83d51325b11b5e000f6f2868e22d415af9",
            },
            "rollback": {
                "patch": "rollback.vfp",
                "patch_bytes": 902,
                "patch_sha256": "e546aabd7d67038f33da8adfbb6fb419bd991b5ced9d7e75f0488cbe77824365",
                "output": "ViperV2Pro_Official_Stock_v2.01.01_Rollback_OfflineCandidate.exe",
                "output_bytes": 4401332,
                "output_sha256": "cc38e2d2ffc28a0da63f233f2e9535e157d2562d59b2ea50c71e928c48585883",
            },
        },
        "asset": {
            "name": "ViperV2Pro-00A5-v2.99.00-offline-r1-patches.zip",
            "bytes": 78272,
            "sha256": "9ff73879821b0445ee3336ab6e1c7bf06a97a9fc0e846f0d7dbd4aba06a23aab",
        },
    }
]

HDR = struct.Struct("<4sII32s32s")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fail(msg: str) -> None:
    raise ValueError(msg)


def check_blob(data: bytes, size: int, digest: str, label: str) -> None:
    if len(data) != size or sha(data) != digest:
        fail(f"{label}: length or SHA-256 mismatch")


def apply(src: bytes, blob: bytes, limit: int) -> bytearray:
    if len(blob) < HDR.size:
        fail("truncated header")
    magic, size, expected, source_sha, output_sha = HDR.unpack_from(blob)
    if magic != b"VFP1" or size != len(src) or expected != limit or source_sha.hex() != sha(src):
        fail("patch header does not match the pinned source and output size")
    out = bytearray()
    cur = HDR.size
    while cur < len(blob):
        op = blob[cur:cur + 1]
        cur += 1
        width = {b"A": 4, b"C": 8}.get(op)
        if width is None or cur + width > len(blob):
            fail("unknown or truncated record")
        count, = struct.unpack_from("<I", blob, cur)
        if not count or len(out) + count > expected:
            fail("invalid output length")
        if op == b"A":
            cur += 4
            if cur + count > len(blob):
                fail("truncated literal")
            out.extend(blob[cur:cur + count])
            cur += count
        else:
            off, = struct.unpack_from("<I", blob, cur + 4)
            cur += 8
            if off + count > len(src):
                fail("invalid copy window")
            out.extend(src[off:off + count])
    check_blob(out, expected, output_sha.hex(), "VFP1 output")
    return out


def read_pinned(path: Path, size: int, digest: str, label: str) -> bytes:
    if not path.is_file() or path.stat().st_size != size:
        fail(f"{label}: unexpected file size")
    data = path.read_bytes()
    check_blob(data, size, digest, label)
    return data


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle", type=Path)
    p.add_argument("official", type=Path)
    p.add_argument("mode", choices=("livehook", "rollback"))
    p.add_argument("out_dir", type=Path, help="Existing directory; output filename is chosen automatically")
    a = p.parse_args()
    if not a.bundle.is_file():
        fail("bundle not found")
    if a.bundle.stat().st_size > max(x["asset"]["bytes"] for x in PINS):
        fail("bundle size out of range")
    raw = a.bundle.read_bytes()
    pin = next((x for x in PINS if (len(raw), sha(raw)) == (x["asset"]["bytes"], x["asset"]["sha256"])), None)
    if pin is None:
        fail("unknown or changed bundle")
    src = read_pinned(a.official, pin["official"]["bytes"], pin["official"]["sha256"], "official updater")
    m = pin["modes"][a.mode]
    if not a.out_dir.is_dir():
        fail("output directory must already exist")
    target = a.out_dir / m["output"]
    if os.path.lexists(target):
        fail("output already exists; refusing to overwrite")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        if z.getinfo(m["patch"]).file_size != m["patch_bytes"]:
            fail("patch entry size mismatch")
        blob = z.read(m["patch"])
    check_blob(blob, m["patch_bytes"], m["patch_sha256"], "patch")
    out = apply(src, blob, m["output_bytes"])
    check_blob(out, m["output_bytes"], m["output_sha256"], "pinned output")
    fd, temp = tempfile.mkstemp(prefix=".vfp-", suffix=".tmp", dir=a.out_dir)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(out)
            f.flush()
            os.fsync(f.fileno())
        read_pinned(Path(temp), m["output_bytes"], m["output_sha256"], "written file")
        if os.name == "nt":
            os.rename(temp, target)
        else:
            os.link(temp, target)
    finally:
        Path(temp).unlink(missing_ok=True)
    print(f"{target.name}  {m['output_bytes']} B  {m['output_sha256']}")
    print("Verified offline only; no updater was run.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        raise SystemExit(str(exc))
