"""One-command Stage 9 offline verification runner (no USB/HID, no stock mutation).
Usage:
  python -E -B -X utf8 stage9/run_all.py          # fast suite (~13s) + SHA256SUMS check
  python -E -B -X utf8 stage9/run_all.py --full   # includes full 290-config RC5+ARM sweep (~120s)
"""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DEFAULT_S3 = r'<SET_ENV_S3_DRIVER_PATH>'


def run_step(rel_script):
    env = dict(os.environ, PYTHONIOENCODING='utf-8')
    env.setdefault('S3_DRIVER', DEFAULT_S3)
    cmd = [sys.executable, '-E', '-B', '-X', 'utf8', str(ROOT / rel_script)]
    print(f'==> RUN {rel_script}', flush=True)
    r = subprocess.run(cmd, cwd=str(ROOT), env=env)
    if r.returncode != 0:
        raise SystemExit(f'FAILED ({r.returncode}): {rel_script}')


def check_sums(sums_file, base_dir, expected_min=1):
    ok = 0
    for ln in sums_file.read_text(encoding='utf-8-sig').splitlines():
        ln = ln.strip()
        if not ln or '  ' not in ln:
            continue
        exp, rel = ln.split('  ', 1)
        tgt = base_dir / rel.lstrip('./\\')
        if not tgt.exists():
            raise SystemExit(f'MISSING in {sums_file.name}: {rel}')
        act = sha256(tgt.read_bytes()).hexdigest()
        if act != exp.lower():
            raise SystemExit(f'SHA256 DRIFT in {sums_file.name}: {rel} ({act} != {exp})')
        ok += 1
    if ok < expected_min:
        raise SystemExit(f'TOO FEW SUMS in {sums_file.name}: {ok}')
    print(f'PASS SHA256SUMS {sums_file.relative_to(ROOT)}: {ok}/{ok}')


def main():
    full = '--full' in sys.argv[1:]
    for script in (
        'stage9/codec/test_rc5.py',
        'stage9/lifecycle/test_state_audit.py',
        'stage9/semantics/test_v3_gap.py',
    ):
        run_step(script)
    if full:
        run_step('stage9/l3_audit.py')
    check_sums(ROOT / 'stage8' / 'SHA256SUMS.txt', ROOT, expected_min=140)
    s9_sums = HERE / 'SHA256SUMS.txt'
    if s9_sums.exists():
        check_sums(s9_sums, HERE, expected_min=10)
    print(f'PASS ALL STAGE 9 (full={full}, offline only, no real hardware)')


if __name__ == '__main__':
    main()
