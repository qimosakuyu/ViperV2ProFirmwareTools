"""DeathAdder V4 Pro (00BE) offline SUIT research CLI (mirrors stage10/v2_dispatch/patch_v2_updater.py).
Strictly offline: never runs any official updater, never builds a flashable EXE, never touches USB/HID.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from build_dav4_offline import build_dav4_rollback_offline, build_dav4_threshold_offline
from suit_audit import audit_suit2, extract_suit2


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("audit", "threshold", "rollback"))
    ap.add_argument("--official", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--low", type=int, default=4000)
    ap.add_argument("--high", type=int, default=10000)
    args = ap.parse_args()

    if args.mode == "audit":
        res = audit_suit2(extract_suit2(args.official))
    elif args.mode == "rollback":
        res = build_dav4_rollback_offline(args.official, out_path=args.out)
    else:
        res = build_dav4_threshold_offline(args.official, low=args.low, high=args.high, out_path=args.out)
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
