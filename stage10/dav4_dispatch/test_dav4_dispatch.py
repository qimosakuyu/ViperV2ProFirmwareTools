"""Offline verification suite for DeathAdder V4 Pro (00BE) Stage 10 SUIT pack.
Never runs the official updater, never touches USB/HID, never modifies the stock file.
"""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from dav4.engine import UPDATER_SHA256
from suit_audit import STOCK_SUIT2_SHA256, audit_suit2, extract_suit2, sha256_hex
from build_dav4_offline import build_dav4_rollback_offline, build_dav4_threshold_offline

DEFAULT_OFFICIAL = Path(
    r"C:\Users\Administrator\Downloads\ViperV4Pro_00E600E5_FirmwareUpdater_v1.04.01等13项文件\DeathAdderV4Pro_00BF00BE_FirmwareUpdater_v1.21.00_r1.exe"
)


def main() -> None:
    official = Path(os.environ.get("DAV4_STOCK", str(DEFAULT_OFFICIAL)))
    if not official.exists():
        raise SystemExit(f"Missing stock updater (set DAV4_STOCK): {official}")

    before_sha = sha256_hex(official.read_bytes())
    assert before_sha == UPDATER_SHA256, f"Stock updater SHA mismatch: {before_sha}"

    # Case 1: Full read-only SUIT envelope audit
    suit2 = extract_suit2(official)
    audit = audit_suit2(suit2)
    assert audit["integrity_ok"] is True
    assert audit["matches_stock_suit2"] is True
    assert audit["outer_cose_sign1"] is None
    assert audit["components"]["#radio"]["cose_sign1"] is None
    assert audit["components"]["#application"]["cose_sign1"] is None
    top_cose = audit["components"]["#top"]["cose_sign1"]
    assert top_cose is not None and top_cose["alg"] == -8 and top_cose["signature_len"] == 64
    assert top_cose["kid_hex"] == "1a4000bb00"
    assert audit["components"]["#top"]["references_radio_auth"] is False
    assert audit["components"]["#top"]["references_app_auth"] is False
    print("PASS Case 1: SUIT2 trust-chain audit (#top Ed25519 kid=1a4000bb00, outer/#radio unsigned SHA-256 chain)")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)

        # Case 2: Byte-identical stock rollback snapshot
        rb_path = td / "dav4_rollback.suit2.bin"
        rb = build_dav4_rollback_offline(official, out_path=rb_path)
        assert rb["byte_identical_to_stock"] is True
        assert rb["output_sha256"] == STOCK_SUIT2_SHA256
        assert sha256_hex(rb_path.read_bytes()) == STOCK_SUIT2_SHA256
        print(f"PASS Case 2: Stock rollback Suit2FWData round-trip exact ({STOCK_SUIT2_SHA256[:16]}...)")

        # Case 3: Dual-threshold patch (3200/12000) + full SUIT digest-chain re-seal
        th_path = td / "dav4_3200_12000.suit2.bin"
        th = build_dav4_threshold_offline(official, low=3200, high=12000, out_path=th_path)
        assert th["audit"]["integrity_ok"] is True
        assert th["app_unchanged"] is True
        assert th["top_ed25519_unchanged"] is True
        assert th["radio_bytes_changed"] == 28
        assert th["output_size"] == len(suit2)
        assert th["audit"]["components"]["#radio"]["payload_sha256_count_in_manifest"] == 3
        assert sha256_hex(th_path.read_bytes()) == th["output_sha256"]
        print(
            f"PASS Case 3: Threshold 3200/12000 SUIT2 rebuilt & verified "
            f"(radio_diff=28B, #application & #top Ed25519 untouched, sha256={th['output_sha256'][:16]}...)"
        )

        # Case 4: Second distinct threshold pair (2000/16000)
        th2 = build_dav4_threshold_offline(official, low=2000, high=16000)
        assert th2["audit"]["integrity_ok"] is True
        assert th2["output_sha256"] != th["output_sha256"]
        assert th2["top_ed25519_unchanged"] is True
        print(f"PASS Case 4: Threshold 2000/16000 SUIT2 rebuilt & verified (sha256={th2['output_sha256'][:16]}...)")

    # Case 5: Negative boundaries (unencodable CMP.W immediate, inverted range, tampered payload)
    for bad_low, bad_high in ((5000, 10000), (12000, 3200), (0, 10000), (4000, 70000)):
        try:
            build_dav4_threshold_offline(official, low=bad_low, high=bad_high)
            raise AssertionError(f"Expected ValueError for {bad_low}/{bad_high}")
        except ValueError:
            pass
    tampered = bytearray(suit2)
    tampered[-10] ^= 0xFF
    assert audit_suit2(bytes(tampered))["integrity_ok"] is False
    print("PASS Case 5: Negative bounds (5000/10000, inverted, OOB) & tampered SUIT2 rejected")

    # Case 6: Stock updater strictly untouched
    after_sha = sha256_hex(official.read_bytes())
    assert after_sha == UPDATER_SHA256
    print("PASS Case 6: Stock updater EXE remained 100% unmodified")
    print("PASS ALL STAGE 10 DAV4 DISPATCH: 100% green (offline SUIT research only, no real hardware)")


if __name__ == "__main__":
    main()
