"""Viper V2 Pro (00A5) offline updater synthesis helper (V3-style CLI).
Synthesizes either a livehook candidate or a stock rollback candidate from an
official ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe without running the updater.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from build_v2_livehook_offline import build_v2_livehook_offline
from build_v2_rollback_offline import build_v2_rollback


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("livehook", "rollback"))
    ap.add_argument("--official", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    if args.mode == "livehook":
        res = build_v2_livehook_offline(args.official, args.out, force=args.force)
    else:
        res = build_v2_rollback(args.official, args.out, force=args.force)
    print(json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
