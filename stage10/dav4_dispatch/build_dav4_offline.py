"""Offline DeathAdder V4 Pro (00BE) SUIT candidate builder (strictly offline).

Modes:
  - rollback: verifies and writes a byte-identical stock Suit2FWData snapshot + JSON receipt.
  - threshold: patches #radio dual DPI thresholds via dav4.engine, updates ONLY the
    unsigned #radio and outer Suit2FWData SHA-256 digest chain, leaves #application and
    #top (including its Ed25519 COSE_Sign1 signature) 100% byte-for-byte untouched,
    verifies every digest link independently, and writes an offline .suit2.bin + JSON receipt.

Never executes the official updater, never builds a flashable EXE, and never accesses USB/HID.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from dav4.engine import HIGH_DEFAULT, LOW_DEFAULT, _cbor, patch, verify
from suit_audit import (
    STOCK_SUIT2_SHA256,
    audit_suit2,
    cbor_bstr,
    extract_suit2,
    sha256_hex,
)


def _replace_exact(blob: bytes, old: bytes, new: bytes, label: str) -> bytes:
    if len(old) != len(new):
        raise ValueError(f"{label}: digest length mismatch ({len(old)} vs {len(new)})")
    count = blob.count(old)
    if count < 1:
        raise ValueError(f"{label}: old digest not found")
    return blob.replace(old, new)


def build_dav4_rollback_offline(official_exe: Path, out_path: Path | None = None) -> dict:
    suit2 = extract_suit2(official_exe)
    report = audit_suit2(suit2)
    if not report["integrity_ok"] or not report["matches_stock_suit2"]:
        raise ValueError("Stock Suit2FWData failed integrity verification")
    if out_path is not None:
        out_path = Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(suit2)
    return {
        "mode": "rollback",
        "stock_suit2_sha256": STOCK_SUIT2_SHA256,
        "output_path": str(out_path) if out_path else None,
        "output_size": len(suit2),
        "output_sha256": sha256_hex(suit2),
        "byte_identical_to_stock": True,
        "audit": report,
    }


def build_dav4_threshold_offline(
    official_exe: Path,
    low: int = LOW_DEFAULT,
    high: int = HIGH_DEFAULT,
    out_path: Path | None = None,
) -> dict:
    suit2 = extract_suit2(official_exe)
    before = audit_suit2(suit2)
    if not before["integrity_ok"] or not before["matches_stock_suit2"]:
        raise ValueError("Stock Suit2FWData failed integrity verification")

    if low == LOW_DEFAULT and high == HIGH_DEFAULT:
        res = build_dav4_rollback_offline(official_exe, out_path=out_path)
        res["mode"] = "threshold"
        res["low"] = low
        res["high"] = high
        return res

    _, env = _cbor(suit2)
    rad_raw = env["#radio"]
    _, rad_sub = _cbor(rad_raw)
    old_radio = rad_sub["#radio"]
    old_radio_hash = hashlib.sha256(old_radio).digest()

    new_radio = patch(old_radio, low, high)
    vreport = verify(old_radio, new_radio, low, high)
    if not vreport.get("ok"):
        raise ValueError(f"dav4.engine.verify failed: {vreport.get('errors')}")
    new_radio_hash = hashlib.sha256(new_radio).digest()

    # Step 1: update #radio manifest digest references to #radio payload
    old_rad_manifest = rad_sub[3]
    new_rad_manifest = _replace_exact(old_rad_manifest, old_radio_hash, new_radio_hash, "#radio manifest")

    # Step 2: update #radio auth[0] digest (sha256 of bstr(manifest))
    old_rad_auth0 = hashlib.sha256(cbor_bstr(old_rad_manifest)).digest()
    new_rad_auth0 = hashlib.sha256(cbor_bstr(new_rad_manifest)).digest()
    new_rad_raw = _replace_exact(rad_raw, old_radio, new_radio, "#radio payload")
    new_rad_raw = _replace_exact(new_rad_raw, old_rad_manifest, new_rad_manifest, "#radio manifest blob")
    new_rad_raw = _replace_exact(new_rad_raw, old_rad_auth0, new_rad_auth0, "#radio auth0")

    # Step 3: update outer Suit2FWData manifest references to #radio auth0 & outer auth0
    old_env_manifest = env[3]
    new_env_manifest = _replace_exact(old_env_manifest, old_rad_auth0, new_rad_auth0, "outer manifest rad_auth0")
    old_env_auth0 = hashlib.sha256(cbor_bstr(old_env_manifest)).digest()
    new_env_auth0 = hashlib.sha256(cbor_bstr(new_env_manifest)).digest()

    new_suit2 = _replace_exact(suit2, rad_raw, new_rad_raw, "outer #radio envelope")
    new_suit2 = _replace_exact(new_suit2, old_env_manifest, new_env_manifest, "outer manifest blob")
    new_suit2 = _replace_exact(new_suit2, old_env_auth0, new_env_auth0, "outer auth0")

    # Independent round-trip verification of resulting Suit2FWData
    after = audit_suit2(new_suit2)
    if not after["integrity_ok"]:
        raise ValueError("Rebuilt Suit2FWData failed independent digest-chain audit")
    if after["components"]["#application"]["envelope_sha256"] != before["components"]["#application"]["envelope_sha256"]:
        raise ValueError("#application envelope unexpectedly changed")
    if after["components"]["#top"]["envelope_sha256"] != before["components"]["#top"]["envelope_sha256"]:
        raise ValueError("#top envelope (Ed25519 COSE_Sign1) unexpectedly changed")
    if after["components"]["#radio"]["payload_sha256"] != new_radio_hash.hex():
        raise ValueError("Rebuilt #radio payload hash mismatch")

    receipt = {
        "mode": "threshold",
        "low": low,
        "high": high,
        "stock_suit2_sha256": STOCK_SUIT2_SHA256,
        "output_path": str(out_path) if out_path else None,
        "output_size": len(new_suit2),
        "output_sha256": sha256_hex(new_suit2),
        "radio_bytes_changed": sum(a != b for a, b in zip(old_radio, new_radio)),
        "suit2_bytes_changed": sum(a != b for a, b in zip(suit2, new_suit2)),
        "app_unchanged": True,
        "top_ed25519_unchanged": True,
        "threshold_verify": vreport,
        "audit": after,
    }
    if out_path is not None:
        out_path = Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(new_suit2)
        out_path.with_suffix(out_path.suffix + ".json").write_text(
            json.dumps(receipt, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    return receipt
