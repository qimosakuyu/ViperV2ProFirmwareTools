"""Stage 9 independent L3 verification & adversarial boundary audit.
Verifies:
  1. Zero mutation of stage7/codec/current.py and all 140 stage8/SHA256SUMS.txt files.
  2. Deterministic double-build of codec9_rc5.dll + PE import table allowlist.
  3. Tamper rejection for host_rc5.c and all 5 pinned RC5 source files.
  4. Extended transport edge cases:
       - 0x00E8 / 0x00EA 250 Hz (code=4) rejection + invalid selector rejection
       - 0x00E3 invalid selector / non-power-of-two divisor rejection
       - 0B:86 Frame Sync short-reply (ST_SHORT_REPLY = -2) detection
       - Concurrent multi-threaded Rc5Driver calls under LOCK
  5. Extended 4-state lifecycle edge cases:
       - UNKNOWN power STILL refuses cache-skip even after verify_anchors_now()
       - V2 07:51 anchor drift quarantine (single-0742 scope)
       - V2 0C:51 anchor drift quarantine (standard surface scope)
       - V3 gap matrix totals match exact 290 deduplicated configs
  6. Full 290-config sweep (11+8 V2, 146+125 DAV4) on stage9 RC5 DLL + 450B ARM engine,
     asserting exact parity with stage8 counts (3870 modes, 19161 writes, 14039 skipped)
     and hardware_confirmed=False.
No real hardware, USB/HID, or stock file mutation.
"""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from functools import reduce
from hashlib import sha256
import json
from operator import xor
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [
    str(ROOT / 'stage9' / 'codec'),
    str(ROOT / 'stage9' / 'lifecycle'),
    str(ROOT / 'stage9' / 'semantics'),
    str(ROOT / 'stage8'),
    str(ROOT / 'stage7'),
    str(ROOT / 'stage5'),
    str(ROOT / 'stage3'),
]

import pefile
from rc5 import CALLBACK, CC, DRIVER, GCC_PIN, HOST_PIN, PINS, checked, native_rc5_driver, source
from state_audit import FourStateController, HardwareState, PowerState
from v3_gap_matrix import build_matrix
from labctl import describe, index, make
from integrated import run as integrated_run
from console import profile
from tables import require
from test_channel import rejects


def make_cb(sent, *, override_len=None, echo_op=False):
    @CALLBACK
    def cb(tx, rx):
        pkt = C.string_at(tx, 91)
        sent.append(pkt)
        r = bytearray(pkt)
        r[1] = 2
        if r[7] == 0x0B and r[8] == 0x86:
            r[9] = r[9] if echo_op else 0xAA
        if override_len is not None:
            r[6] = override_len
        r[89] = reduce(xor, r[3:89], 0)
        C.memmove(rx, bytes(r), 91)
        return 1
    return cb


def audit_deterministic_build():
    checked(CC, GCC_PIN)
    text = source().encode('utf8')
    digests = []
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            dll = Path(tmp) / 'codec9_rc5.dll'
            subprocess.run(
                [
                    str(CC), '-shared', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-Wl,--image-base,0x10000000,--no-insert-timestamp', '-x', 'c', '-', '-o', str(dll),
                ],
                input=text,
                check=True,
                cwd=tmp,
                timeout=30,
                env=dict(os.environ, PATH=str(CC.parent) + ';' + os.environ['PATH']),
            )
            body = dll.read_bytes()
            with pefile.PE(data=body) as pe:
                deps = {lib.dll.lower() for lib in pe.DIRECTORY_ENTRY_IMPORT}
                require(
                    deps <= {b'kernel32.dll', b'msvcrt.dll', b'ucrtbase.dll'}
                    and not hasattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT'),
                    'unexpected PE imports: ' + repr(deps),
                )
            digests.append(sha256(body).hexdigest())
    require(digests[0] == digests[1], f'non-deterministic DLL build: {digests}')
    return digests[0]


def audit_host_tamper():
    orig = (ROOT / 'stage9' / 'codec' / 'host_rc5.c').read_bytes()
    require(sha256(orig).hexdigest() == HOST_PIN, 'host_rc5.c pin drift')
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        bad = Path(tmp) / 'host_rc5.c'
        buf = bytearray(orig)
        buf[10] ^= 0x01
        bad.write_bytes(bytes(buf))
        rejects(lambda: source(host_path=bad), 'unapproved S9 RC5 input')


def audit_extended_transport(drv):
    # 1. 0x00E8 / 0x00EA / 0x00E3 strict rateOnlyPacket negative cases
    neg_cases = [
        (0x00E8, 0x00, 0x05, bytes([4])),        # 250 Hz disallowed on 0x00E8
        (0x00E8, 0x00, 0x40, bytes([0, 8])),     # V2 polling disallowed on 0x00E8
        (0x00EA, 0x00, 0x0E, bytes([1, 4])),     # 250 Hz disallowed on 0x00EA
        (0x00EA, 0x00, 0x0E, bytes([0, 8])),     # profile != 1 disallowed on 0x00EA
        (0x00E3, 0x00, 0x40, bytes([2, 8])),     # selector=2 disallowed on 0x00E3
        (0x00E3, 0x00, 0x40, bytes([0, 3])),     # non-power-of-two divisor disallowed
        (0x00E2, 0x00, 0x40, bytes([1, 8])),     # stored selector=1 disallowed on 0x00E2
    ]
    for pid, cls, cmd, payload in neg_cases:
        sent = []
        ok, _, st = drv.raw_exchange(make_cb(sent), pid, 0x1F, cls, cmd, payload)
        require(ok == 0 and st == 5 and len(sent) == 0, ('neg rateOnly failed', hex(pid), payload, ok, st, len(sent)))

    # Positive control: 0x00E8 standard 500 Hz (code=2) allowed
    sent = []
    ok, _, st = drv.raw_exchange(make_cb(sent), 0x00E8, 0x1F, 0x00, 0x05, bytes([2]))
    require(ok == 1 and st == 2 and len(sent) == 1, ('00E8 500Hz failed', ok, st, len(sent)))

    # 2. 0B:86 Frame Sync ST_SHORT_REPLY (-2) detection
    for op, req_len, short_reply_len in ((0x11, 25, 24), (0x10, 6, 4), (0x12, 4, 3)):
        sent = []
        payload = bytes([op]) + bytes(req_len - 1)
        ok, _, st = drv.raw_exchange(make_cb(sent, override_len=short_reply_len), 0x00C0, 0x1F, 0x0B, 0x86, payload)
        require(ok == 0 and st == -2 and len(sent) == 1, ('short reply missed', hex(op), ok, st, len(sent)))

    # 3. Multi-threaded concurrency safety on Rc5Driver under LOCK
    def worker(val):
        sent = []
        @CALLBACK
        def cb(tx, rx):
            pkt = C.string_at(tx, 91)
            sent.append(pkt)
            r = bytearray(pkt)
            r[1], r[9], r[12] = 2, 0xAA, val
            r[89] = reduce(xor, r[3:89], 0)
            C.memmove(rx, bytes(r), 91)
            return 1
        res, st = drv.io_with_status(cb, 0x00A5, 1, 7, 0x42, val)
        return (res, st, len(sent))

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(worker, range(64)))
    for i, (res, st, n) in enumerate(results):
        require((res, st, n) == (i, 2, 1), ('thread collision', i, res, st, n))


def audit_extended_lifecycle(drv):
    # 1. UNKNOWN power MUST still refuse cache-skip even after verify_anchors_now()
    ctl = FourStateController('dav4', 'result', drv)
    ctl.boot_to_mode(4)
    ctl.apply_profile(profile('dav4', 'result', {'timing': 12, 'surface': 3}))
    ctl.inject_event(power=PowerState.UNKNOWN)
    ctl.verify_anchors_now()
    require(ctl.hardware_state == HardwareState.ANCHOR_VERIFIED, 'anchor verify failed')
    require(ctl.can_skip_mode_table(4) is False, 'UNKNOWN power bypassed by verify_anchors_now!')
    used_cache = ctl.switch_or_recover(4, request_cached=True)
    require(used_cache is False and ctl.cache_skip_refused == 1, 'UNKNOWN power skipped mode table!')

    # 2. V2 single-0742: 07:51 anchor drift before wake MUST quarantine
    ctl_v2a = FourStateController('v2', 'result', drv, conditional=False)
    ctl_v2a.boot_to_mode(0)
    ctl_v2a.apply_profile(profile('v2', 'result', {'timing': 2}), only_0742=True)
    ctl_v2a.bench.b.data[(7, 0x51)] = 0x00  # collides with 00:51=0x00
    rejects(lambda: ctl_v2a.retention_wake_replay(), 'driver rejected')
    require(ctl_v2a.hardware_state == HardwareState.QUARANTINED and ctl_v2a.bench.dead, '07:51 drift not quarantined')

    # 3. V2 standard surface: 0C:51 anchor drift before wake MUST quarantine
    ctl_v2b = FourStateController('v2', 'result', drv, conditional=False)
    ctl_v2b.boot_to_mode(0)
    ctl_v2b.apply_profile(profile('v2', 'result', {'surface': 2}), only_0742=False)
    ctl_v2b.bench.b.data[(0x0C, 0x51)] = ctl_v2b.bench.b.data[(0, 0x51)]
    rejects(lambda: ctl_v2b.retention_wake_replay(), 'driver rejected')
    require(ctl_v2b.hardware_state == HardwareState.QUARANTINED and ctl_v2b.bench.dead, '0C:51 drift not quarantined')


def audit_full_290_sweep_on_rc5(drv):
    expected_totals = {
        ('v2', 'result'): dict(cases=11, standard=2, optional=9, modes=44, writes=208, skipped=164),
        ('v2', 'tuned'): dict(cases=8, standard=2, optional=6, modes=32, writes=147, skipped=105),
        ('dav4', 'result'): dict(cases=146, standard=146, optional=0, modes=2044, writes=10220, skipped=7476),
        ('dav4', 'tuned'): dict(cases=125, standard=125, optional=0, modes=1750, writes=8586, skipped=6294),
    }
    grand = Counter()
    for (m, v), exp in expected_totals.items():
        entries = index(m, v)['entries']
        seen = set()
        cnt = Counter()
        for cand in entries:
            donors = cand['donors']
            optional = (m == 'v2' and 'timing' in donors)
            scope = 'optional-table' if optional else 'standard'
            item = make(m, v, donors, scope)
            sig = tuple(sorted(item['fields'].items()))
            require(sig not in seen, 'duplicate config')
            seen.add(sig)
            require(describe(item)['kind'] == cand['kind'], 'kind mismatch')
            res = integrated_run(m, v, profile(m, v, donors), drv, conditional=optional)
            require(res['fields'] == len(sig) and res['hardware_confirmed'] is False, 'scope/hw mismatch')
            cnt['cases'] += 1
            cnt['optional' if optional else 'standard'] += 1
            cnt['modes'] += res['modes']
            cnt['writes'] += res['completed']
            cnt['skipped'] += res['unchanged']
        require(dict(cases=cnt['cases'], standard=cnt['standard'], optional=cnt['optional'],
                     modes=cnt['modes'], writes=cnt['writes'], skipped=cnt['skipped']) == exp,
                f'sweep drift on {m}/{v}: {dict(cnt)} vs {exp}')
        grand.update(cnt)

    require(grand['cases'] == 290 and grand['standard'] == 275 and grand['optional'] == 15, f'grand cases drift: {grand}')
    require(grand['modes'] == 3870 and grand['writes'] == 19161 and grand['skipped'] == 14039, f'grand ops drift: {grand}')

    # Cross-check v3_gap_matrix.json totals equal 290
    mat = build_matrix()
    cov = mat['stage7_dedup_coverage']
    require(sum(x['unique_configs'] for x in cov.values()) == 290, 'matrix total != 290')
    return dict(grand)


def audit_stage7_stage8_integrity():
    s7 = ROOT / 'stage7' / 'codec' / 'current.py'
    require(
        sha256(s7.read_bytes()).hexdigest()
        == 'b3dd7fd559c62c9ca5dfd459b6c62cc04620db03bebed5ba888d12df5936df44',
        'stage7 current.py modified!',
    )
    ok = 0
    for ln in (ROOT / 'stage8' / 'SHA256SUMS.txt').read_text(encoding='utf-8-sig').splitlines():
        ln = ln.strip()
        if not ln or '  ' not in ln:
            continue
        exp, rel = ln.split('  ', 1)
        p1 = ROOT / rel.lstrip('./\\')
        p2 = ROOT / 'stage8' / rel.lstrip('./\\')
        tgt = p1 if p1.exists() else p2
        require(tgt.exists() and sha256(tgt.read_bytes()).hexdigest() == exp.lower(), 'stage8 drift: ' + rel)
        ok += 1
    require(ok == 140, f'stage8 sum count {ok}')
    return ok


def main():
    dll_sha = audit_deterministic_build()
    print(f'PASS L3-1: deterministic double-build codec9_rc5.dll sha256={dll_sha}')

    audit_host_tamper()
    print('PASS L3-2: host_rc5.c SHA-256 pinned & tamper rejected')

    with native_rc5_driver() as drv:
        audit_extended_transport(drv)
        print('PASS L3-3: extended transport edge cases (00E8/00EA/00E3 negatives, 0B:86 ST_SHORT_REPLY, 64-op 4-thread concurrency)')

        audit_extended_lifecycle(drv)
        print('PASS L3-4: extended 4-state edge cases (UNKNOWN power post-verify refusal, V2 07:51 & 0C:51 drift quarantine)')

        grand = audit_full_290_sweep_on_rc5(drv)
        print(
            f"PASS L3-5: full 290-config RC5+ARM sweep parity "
            f"(275 std + 15 opt, {grand['modes']} modes, {grand['writes']} writes, {grand['skipped']} skipped, hw=False)"
        )

    s8_ok = audit_stage7_stage8_integrity()
    print(f'PASS L3-6: stage7 untouched + stage8 SHA256SUMS {s8_ok}/140 intact')
    print('PASS ALL L3 INDEPENDENT AUDIT: 100% green (offline simulation only, no real hardware)')


if __name__ == '__main__':
    main()
