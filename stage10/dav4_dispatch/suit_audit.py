"""Read-only SUIT envelope inspector for DeathAdder V4 Pro (00BE, Suit2FWData).
Never executes the official updater or accesses USB/HID.
"""
from __future__ import annotations

import hashlib
import io
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dav4.engine import RADIO_SHA256, UPDATER_SHA256, _cbor, _resources

STOCK_SUIT2_SHA256 = "06b9efc9acaedda275a968938b809d20cf9f09fdcd70940d5301dc35c6f8ea42"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cbor_bstr(payload: bytes) -> bytes:
    n = len(payload)
    if n < 24:
        return bytes([0x40 + n]) + payload
    if n < 256:
        return bytes([0x58, n]) + payload
    if n < 65536:
        return bytes([0x59, (n >> 8) & 0xFF, n & 0xFF]) + payload
    return bytes([0x5A]) + n.to_bytes(4, "big") + payload


def verify_envelope_digest(sub: dict) -> tuple[bool, str, str]:
    auth = _cbor(sub[2])
    expected = _cbor(auth[0])[1]
    actual = hashlib.sha256(cbor_bstr(sub[3])).digest()
    return actual == expected, expected.hex(), actual.hex()


def inspect_cose_sign1(auth_bytes: bytes) -> dict | None:
    auth = _cbor(auth_bytes)
    if len(auth) < 2:
        return None
    item = _cbor(auth[1])
    if not (isinstance(item, tuple) and len(item) == 2 and item[0] == 18):
        return None
    protected_raw, unprotected, payload, sig = item[1]
    protected = _cbor(protected_raw)
    return {
        "cbor_tag": 18,
        "alg": protected.get(1),
        "alg_name": "EdDSA (Ed25519)" if protected.get(1) == -8 else str(protected.get(1)),
        "kid_hex": protected.get(4, b"").hex() if isinstance(protected.get(4), bytes) else None,
        "signature_len": len(sig) if isinstance(sig, bytes) else None,
        "signature_prefix": sig[:12].hex() if isinstance(sig, bytes) else None,
        "has_unprotected": bool(unprotected),
        "detached_payload": payload is None,
    }


def extract_suit2(updater_path: Path) -> bytes:
    raw = Path(updater_path).read_bytes()
    actual_sha = sha256_hex(raw)
    if actual_sha != UPDATER_SHA256:
        raise ValueError(f"Updater SHA-256 mismatch: got {actual_sha}, expected {UPDATER_SHA256}")
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        res = zf.read("DeviceUpdater.resources")
    return _resources(res)["Suit2FWData"]


def _verify_nested_sub(raw: bytes, parent_manifest: bytes) -> dict:
    stag, sub = _cbor(raw)
    if stag == 107 and isinstance(sub, dict) and 2 in sub and 3 in sub:
        d_ok, d_exp, _ = verify_envelope_digest(sub)
        payload_ok = True
        for k, v in sub.items():
            if isinstance(k, str):
                ph = hashlib.sha256(v).digest()
                if sub[3].count(ph) < 1:
                    payload_ok = False
        return {
            "kind": "suit_envelope",
            "size": len(raw),
            "sha256": sha256_hex(raw),
            "digest_ok": d_ok,
            "auth_sha256": d_exp,
            "referenced_in_parent": bytes.fromhex(d_exp) in parent_manifest,
            "payload_ok": payload_ok,
        }
    ph = hashlib.sha256(raw).digest()
    return {
        "kind": "raw",
        "size": len(raw),
        "sha256": ph.hex(),
        "digest_ok": True,
        "referenced_in_parent": ph in parent_manifest,
        "payload_ok": ph in parent_manifest,
    }


def audit_suit2(suit2: bytes) -> dict:
    tag, env = _cbor(suit2)
    if tag != 107:
        raise ValueError(f"Expected SUIT tag 107, got {tag}")
    env_ok, env_exp, _ = verify_envelope_digest(env)

    report = {
        "suit2_size": len(suit2),
        "suit2_sha256": sha256_hex(suit2),
        "matches_stock_suit2": sha256_hex(suit2) == STOCK_SUIT2_SHA256,
        "outer_digest_ok": env_ok,
        "outer_auth_sha256": env_exp,
        "outer_cose_sign1": inspect_cose_sign1(env[2]),
        "components": {},
        "boundaries": {
            "physical_confirmation": False,
            "live_0b86_dispatch_verified": False,
            "unsigned_outer_and_radio_envelope": inspect_cose_sign1(env[2]) is None,
            "top_has_ed25519_cose_sign1": False,
            "on_device_signature_policy_verified": False,
        },
    }

    env_manifest = _cbor(env[3])
    for name in ("#radio", "#application", "#top"):
        sub_raw = env[name]
        stag, sub = _cbor(sub_raw)
        if stag != 107:
            raise ValueError(f"{name}: expected SUIT tag 107, got {stag}")
        d_ok, d_exp, _ = verify_envelope_digest(sub)
        cose = inspect_cose_sign1(sub[2])
        d_bytes = bytes.fromhex(d_exp)
        entry = {
            "envelope_size": len(sub_raw),
            "envelope_sha256": sha256_hex(sub_raw),
            "digest_ok": d_ok,
            "auth_sha256": d_exp,
            "referenced_in_outer_manifest": d_bytes in env[3],
            "referenced_in_outer_seq18": d_bytes in env_manifest.get(18, b""),
            "cose_sign1": cose,
        }
        if name in sub:
            p = sub[name]
            ph = hashlib.sha256(p).digest()
            entry["payload_size"] = len(p)
            entry["payload_sha256"] = ph.hex()
            entry["payload_sha256_count_in_manifest"] = sub[3].count(ph)
            if name == "#radio":
                entry["matches_stock_radio"] = ph.hex() == RADIO_SHA256
        elif name == "#top":
            nested = {
                nk: _verify_nested_sub(sub[nk], sub[3])
                for nk in sorted(k for k in sub.keys() if isinstance(k, str))
            }
            entry["nested"] = nested
            entry["nested_keys"] = sorted(nested.keys())
            entry["references_radio_auth"] = bytes.fromhex(report["components"]["#radio"]["auth_sha256"]) in sub[3]
            entry["references_app_auth"] = bytes.fromhex(report["components"]["#application"]["auth_sha256"]) in sub[3]
            report["boundaries"]["top_has_ed25519_cose_sign1"] = cose is not None and cose.get("alg") == -8
        report["components"][name] = entry

    top_nested = report["components"]["#top"].get("nested", {})
    top_nested_ok = all(
        v["digest_ok"] and v["referenced_in_parent"] and v["payload_ok"]
        for v in top_nested.values()
    )
    all_ok = (
        env_ok
        and all(c["digest_ok"] and c["referenced_in_outer_manifest"] for c in report["components"].values())
        and report["components"]["#radio"]["payload_sha256_count_in_manifest"] >= 1
        and report["components"]["#application"]["payload_sha256_count_in_manifest"] >= 1
        and top_nested_ok
    )
    report["integrity_ok"] = all_ok
    return report
