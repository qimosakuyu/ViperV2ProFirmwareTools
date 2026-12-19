"""Offline DFP1 patch applier for DeathAdder V4 Pro (00BE) Suit2FWData.
Never executes an official updater, never builds a flashable EXE, never touches USB/HID.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from make_dav4_patch import apply_dfp
from suit_audit import audit_suit2, extract_suit2, sha256_hex


def apply_patch_file(official_exe: Path, patch_path: Path, out_path: Path, expected_out_sha256: str | None = None) -> dict:
    src = extract_suit2(official_exe)
    patch = Path(patch_path).read_bytes()
    out = apply_dfp(src, patch)
    out_sha = sha256_hex(out)
    if expected_out_sha256 and out_sha != expected_out_sha256.lower():
        raise ValueError(f"Output SHA-256 mismatch: got {out_sha}, expected {expected_out_sha256}")
    audit = audit_suit2(out)
    if not audit["integrity_ok"]:
        raise ValueError("Patched Suit2FWData failed independent digest-chain audit")
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".dfp-", suffix=".tmp", dir=out_path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(out)
            f.flush()
            os.fsync(f.fileno())
        if sha256_hex(Path(tmp).read_bytes()) != out_sha:
            raise ValueError("Written temp file SHA-256 mismatch")
        os.replace(tmp, out_path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return {
        "output_path": str(out_path),
        "output_size": len(out),
        "output_sha256": out_sha,
        "patch_size": len(patch),
        "patch_sha256": hashlib.sha256(patch).hexdigest(),
        "audit_integrity_ok": True,
        "top_ed25519_unchanged": audit["components"]["#top"]["cose_sign1"]["kid_hex"] == "1a4000bb00",
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--official", type=Path, required=True)
    ap.add_argument("--patch", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--expect-sha256", type=str, default=None)
    args = ap.parse_args()
    res = apply_patch_file(args.official, args.patch, args.out, args.expect_sha256)
    import json
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
