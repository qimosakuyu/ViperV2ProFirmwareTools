"""Read-only DeathAdder V4 Pro (00BE) #radio layout & 0x0B dispatch recon.
No Frame Sync, no updater execution, no USB/HID access.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from dav4.engine import RADIO_BASE, RADIO_SIZE, _cbor
from suit_audit import extract_suit2, sha256_hex

RADIO_SLOT_SIZE = 0x00076000  # from SUIT #radio manifest (483,328 B)


def recon_radio(official_exe: Path) -> dict:
    suit2 = extract_suit2(official_exe)
    _, env = _cbor(suit2)
    _, rad_sub = _cbor(env["#radio"])
    rad = rad_sub["#radio"]
    _, app_sub = _cbor(env["#application"])
    app = app_sub["#application"]
    _, top_sub = _cbor(env["#top"])
    _, sec_sub = _cbor(top_sub["#secdom"])
    _, sys_sub = _cbor(top_sub["#sysctrl"])

    id_off = rad.find(b"Razer DeathAdder V4")
    cmp_0b_hits = [hex(RADIO_BASE + m.start()) for m in re.finditer(rb"\x0b\x28", rad)]
    mov_r1_42_hits = [hex(RADIO_BASE + m.start()) for m in re.finditer(rb"\x42\x21", rad)]
    mov_r0_07_hits = [hex(RADIO_BASE + m.start()) for m in re.finditer(rb"\x07\x20", rad)]

    return {
        "device": "Razer DeathAdder V4 Pro (00BE mouse)",
        "platform_evidence": {
            "secdom_files": sorted(k for k in sec_sub.keys() if isinstance(k, str)),
            "sysctl_files": sorted(k for k in sys_sub.keys() if isinstance(k, str)),
        },
        "radio": {
            "base_va": hex(RADIO_BASE),
            "payload_bytes": len(rad),
            "payload_sha256": sha256_hex(rad),
            "slot_bytes_from_manifest": RADIO_SLOT_SIZE,
            "trailing_unused_bytes_in_slot": RADIO_SLOT_SIZE - len(rad),
            "model_string_va": hex(RADIO_BASE + id_off) if id_off >= 0 else None,
            "internal_cave_256b_count": len(re.findall(rb"\xff{256,}|\x00{256,}", rad)),
            "cmp_r0_0b_hits": cmp_0b_hits,
            "movs_r1_42_hits": mov_r1_42_hits,
            "movs_r0_07_hits_count": len(mov_r0_07_hits),
        },
        "application": {
            "payload_bytes": len(app),
            "payload_sha256": sha256_hex(app),
        },
        "dispatch_status": {
            "frame_sync_included": False,
            "verified_live_0b86_hook": False,
            "reason": "00BE runs Nordic nRF54H20 SUIT firmware; live USB/HID 0B:86 handler and on-device signature policy are not yet verified on real hardware.",
        },
    }


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--official", type=Path, required=True)
    args = ap.parse_args()
    print(json.dumps(recon_radio(args.official), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
