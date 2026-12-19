"""Stage 9 RC5 (7eb5f30) offline codec & transport-gate verification.
Tests:
  1. Hash pinning & tamper rejection + stage7/stage8 untouched check.
  2. Real 91-PID DEV_SPI_ALLOW gate (blocked PIDs return status=5 with 0 frames sent).
  3. DEV_POLL_ONLY gate (including 0x00F1 dockBound=0 block & valid rateOnlyPacket pass).
  4. 0B:86 Frame Sync opcodes (0x10/0x11/0x12) + echo unsupported + invalid op/len rejection.
  5. frameSyncLocksFps 4-state lock verification.
  6. Full 8,192 paired GET/SET + 20 write fault controls + 432 Channel routes vs S3 legacy.
No HID, no updater, no real hardware.
"""
import ctypes as C
from functools import reduce
from hashlib import sha256
import importlib.util
from operator import xor
import os
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / 'stage3')]

from rc5 import CALLBACK, DRIVER, PINS, checked, native_rc5_driver
from channel import Channel, GET, PID, SET, request
from test_channel import all_routes, codec, faults, framing, profiles, rejects
from tables import groups, require

LEGACY = Path(os.environ.get(
    'S3_DRIVER',
    r'<SET_ENV_S3_DRIVER_PATH>',
))

DEV_SPI_ALLOW = 1 << 8
DEV_POLL_ONLY = 1 << 9

FS_FLAG_ENABLE = 1 << 0
FS_FLAG_LOCKED = 1 << 1
FS_FLAG_HW_ARMED = 1 << 2
FS_FLAG_FAULT_LATCH = 1 << 3
FS_FLAG_IDLE_HOLD = 1 << 4
FS_FLAG_MANUAL_P = 1 << 5
FS_FLAG_ALLOW_8K = 1 << 6
FS_FLAG_RESTORE_PENDING = 1 << 7


def legacy_driver():
    spec = importlib.util.spec_from_file_location('s3_legacy_ref', ROOT / 'stage3' / 'host.py')
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    old.DRIVER = LEGACY
    checked(LEGACY / 'settings.h', '25ff544d045fd4c04e0e5016455aefed8731ea8106cb7ac249b46e823c1f324c')
    return old.native_driver()


def check_stage7_stage8_untouched():
    s7_cur = ROOT / 'stage7' / 'codec' / 'current.py'
    require(
        sha256(s7_cur.read_bytes()).hexdigest()
        == 'b3dd7fd559c62c9ca5dfd459b6c62cc04620db03bebed5ba888d12df5936df44',
        'stage7/codec/current.py changed!',
    )
    sums_path = ROOT / 'stage8' / 'SHA256SUMS.txt'
    ok = 0
    for ln in sums_path.read_text(encoding='utf-8-sig').splitlines():
        ln = ln.strip()
        if not ln or '  ' not in ln:
            continue
        exp, rel = ln.split('  ', 1)
        p1 = ROOT / rel.lstrip('./\\')
        p2 = ROOT / 'stage8' / rel.lstrip('./\\')
        tgt = p1 if p1.exists() else p2
        require(tgt.exists(), 'stage8 missing: ' + rel)
        require(sha256(tgt.read_bytes()).hexdigest() == exp.lower(), 'stage8 drift: ' + rel)
        ok += 1
    require(ok == 140, f'unexpected stage8 sum count: {ok}')
    return ok


def check_hash_tamper():
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        tmp_dir = Path(tmp)
        for fn in PINS:
            shutil.copy2(DRIVER / fn, tmp_dir / fn)
        for fn in PINS:
            orig = (tmp_dir / fn).read_bytes()
            tampered = bytearray(orig)
            tampered[0] ^= 0x01
            (tmp_dir / fn).write_bytes(bytes(tampered))
            rejects(lambda: checked(tmp_dir / fn, PINS[fn]), 'unapproved S9 RC5 input')
            (tmp_dir / fn).write_bytes(orig)


def make_ok_cb(sent_list, reply_byte12=None, echo_op=False, override_status=2):
    @CALLBACK
    def cb(tx, rx):
        pkt = C.string_at(tx, 91)
        sent_list.append(pkt)
        r = bytearray(pkt)
        r[1] = override_status
        if r[7] == 0x0B and r[8] == 0x86:
            r[9] = r[9] if echo_op else 0xAA
            if reply_byte12 is not None:
                r[12] = reply_byte12
        r[89] = reduce(xor, r[3:89], 0)
        C.memmove(rx, bytes(r), 91)
        return 1
    return cb


def exercise_pair(driver, pid, op, key, val, scenario):
    sent = []

    @CALLBACK
    def cb(tx, rx):
        packet = C.string_at(tx, 91)
        sent.append(packet)
        r = bytearray(packet)
        r[1] = 2
        r[9] = 0xAA
        r[12] = val
        if scenario == 'drop':
            return 0
        if scenario == 'busy' or (scenario == 'once' and len(sent) == 1):
            r[1], r[9] = 3, 0xBB
        if scenario == 'short-busy':
            r[1], r[9], r[6] = 3, 0xBB, 3
        if scenario == 'standard-busy':
            r[1] = 1
        if scenario == 'oversize':
            r[6] = 81
        if scenario == 'echo':
            r[9] = op
        if scenario == 'wrong-address':
            r[11] ^= 1
        if scenario == 'wrong-value':
            r[12] ^= 1
        r[89] = reduce(xor, r[3:89], 0) ^ int(scenario == 'bad-xor')
        C.memmove(rx, bytes(r), 91)
        return 1

    payload = val if op == SET else 0
    result = driver(cb, pid, op, *key, payload)
    count = {'once': 2, 'busy': 3}.get(scenario, 1)
    require(sent == [request(op, *key, payload)] * count, (pid, key, scenario, len(sent)))
    expect = val if scenario in ('ok', 'once') else -1
    require(result == expect, (pid, key, scenario, result))
    return sent, result


def check_spi_whitelist_gate(drv):
    devs = drv.devices()
    require(len(devs) == 91, f'expected 91 RC5 PIDs, got {len(devs)}')
    allowed_n = 0
    blocked_n = 0

    for pid, caps in devs:
        has_spi = bool(caps & DEV_SPI_ALLOW)
        for op, val in ((GET, 0), (SET, 0x55)):
            sent = []
            cb = make_ok_cb(sent, reply_byte12=0x55)
            res, st = drv.io_with_status(cb, pid, op, 7, 0x42, val)
            if has_spi:
                require(res == 0x55 and st == 2 and len(sent) == 1, (hex(pid), op, res, st, len(sent)))
                allowed_n += 1
            else:
                require(res == -1 and st == 5 and len(sent) == 0, (hex(pid), op, res, st, len(sent)))
                blocked_n += 1

    # Unknown PIDs must also be blocked with status=5 and 0 frames sent
    for unknown_pid in (0x0000, 0x0001, 0x00FF, 0xFFFF):
        for op, val in ((GET, 0), (SET, 0x55)):
            sent = []
            cb = make_ok_cb(sent, reply_byte12=0x55)
            res, st = drv.io_with_status(cb, unknown_pid, op, 7, 0x42, val)
            require(res == -1 and st == 5 and len(sent) == 0, (hex(unknown_pid), op, res, st, len(sent)))
            blocked_n += 1

    return len(devs), allowed_n, blocked_n


def check_poll_only_and_framesync_gates(drv):
    # 1. DEV_POLL_ONLY: non-polling SET blocked with status=5 and 0 frames sent
    poll_only_pids = [pid for pid, caps in drv.devices() if caps & DEV_POLL_ONLY]
    require(
        set(poll_only_pids) == {0x00E2, 0x00E3, 0x00E7, 0x00E8, 0x00EA, 0x00EB, 0x00F1},
        f'unexpected DEV_POLL_ONLY set: {[hex(x) for x in poll_only_pids]}',
    )
    for pid in poll_only_pids:
        sent = []
        cb = make_ok_cb(sent)
        # Try DPI write (cls=0x04, cmd=0x05) -> must be blocked
        ok, _, st = drv.raw_exchange(cb, pid, 0x1F, 0x04, 0x05, bytes([0x01, 0x03, 0x20, 0x03, 0x20]))
        require(ok == 0 and st == 5 and len(sent) == 0, (hex(pid), 'dpi', ok, st, len(sent)))
        # Try 0B:86 SPI write -> blocked by DEV_SPI_ALLOW with status=5 and 0 frames
        ok, _, st = drv.raw_exchange(cb, pid, 0x1F, 0x0B, 0x86, bytes([1, 7, 0x42, 0x55]))
        require(ok == 0 and st == 5 and len(sent) == 0, (hex(pid), 'spi', ok, st, len(sent)))

    # 0x00F1 dockBound=0 must block raw 00:40 SET
    sent = []
    ok, _, st = drv.raw_exchange(make_ok_cb(sent), 0x00F1, 0x1F, 0x00, 0x40, bytes([0, 8]))
    require(ok == 0 and st == 5 and len(sent) == 0, ('00F1 raw 00:40', ok, st, len(sent)))

    # Valid rateOnlyPacket cases must pass
    valid_rate_cases = [
        (0x00E2, 0x00, 0x40, bytes([0, 1])),   # 8K
        (0x00E3, 0x00, 0x40, bytes([1, 8])),   # stored 1K
        (0x00EB, 0x00, 0x40, bytes([0, 8])),   # 1K (>=8)
        (0x00EA, 0x00, 0x0E, bytes([1, 8])),   # profile 1, 125Hz
        (0x00E7, 0x00, 0x05, bytes([8])),      # standard 125Hz
    ]
    for pid, cls, cmd, payload in valid_rate_cases:
        sent = []
        ok, _, st = drv.raw_exchange(make_ok_cb(sent), pid, 0x1F, cls, cmd, payload)
        require(ok == 1 and st == 2 and len(sent) == 1, (hex(pid), cls, cmd, ok, st, len(sent)))

    # 0x00EB rejects 2K/4K/8K (code < 8)
    sent = []
    ok, _, st = drv.raw_exchange(make_ok_cb(sent), 0x00EB, 0x1F, 0x00, 0x40, bytes([0, 1]))
    require(ok == 0 and st == 5 and len(sent) == 0, ('00EB 8K blocked', ok, st, len(sent)))

    # 2. 0B:86 Frame Sync opcodes on allowed PID (0x00C0 Viper V3 Pro)
    for op, length in ((0x10, 6), (0x11, 25), (0x12, 4)):
        payload = bytes([op]) + bytes(length - 1)
        sent = []
        ok, out, st = drv.raw_exchange(make_ok_cb(sent), 0x00C0, 0x1F, 0x0B, 0x86, payload)
        require(ok == 1 and st == 2 and out[0] == 0xAA and len(sent) == 1, (hex(op), ok, st, len(sent)))
        # Echo unchanged op -> unsupported status=5
        sent = []
        ok, _, st = drv.raw_exchange(make_ok_cb(sent, echo_op=True), 0x00C0, 0x1F, 0x0B, 0x86, payload)
        require(ok == 0 and st == 5 and len(sent) == 1, (hex(op), 'echo', ok, st))

    # Invalid 0B:86 op/len -> rejected before sending any frame
    for bad_payload in (bytes([0x10, 0, 0, 0]), bytes([0x11, 0, 0, 0]), bytes([0x99, 0, 0, 0])):
        sent = []
        ok, _, _ = drv.raw_exchange(make_ok_cb(sent), 0x00C0, 0x1F, 0x0B, 0x86, bad_payload)
        require(ok == 0 and len(sent) == 0, ('bad 0B:86', bad_payload, ok, len(sent)))

    # 3. frameSyncLocksFps 4-state lock check + non-locking flags check
    require(drv.frame_sync_locks_fps(0, 0) is False, 'clean off should unlock')
    for non_lock in (FS_FLAG_LOCKED, FS_FLAG_HW_ARMED, FS_FLAG_IDLE_HOLD, FS_FLAG_MANUAL_P, FS_FLAG_ALLOW_8K):
        require(drv.frame_sync_locks_fps(0, non_lock) is False, f'non-locking flag {hex(non_lock)} should not lock')
    require(drv.frame_sync_locks_fps(1, 0) is True, 'uncertain must lock')
    require(drv.frame_sync_locks_fps(0, FS_FLAG_ENABLE) is True, 'enable must lock')
    require(drv.frame_sync_locks_fps(0, FS_FLAG_RESTORE_PENDING) is True, 'restore_pending must lock')
    require(drv.frame_sync_locks_fps(0, FS_FLAG_FAULT_LATCH) is True, 'fault_latch must lock')


def main():
    s8_ok = check_stage7_stage8_untouched()
    check_hash_tamper()
    print(f'PASS Group 1: 5 RC5 pins verified + tamper rejected; stage7 untouched; stage8 sums {s8_ok}/140')

    with legacy_driver() as old, native_rc5_driver() as rc5:
        n_devs, n_allow, n_block = check_spi_whitelist_gate(rc5)
        print(f'PASS Group 2: {n_devs} RC5 PIDs + 4 unknown PIDs swept ({n_allow} allowed, {n_block} blocked status=5 zero-TX)')

        check_poll_only_and_framesync_gates(rc5)
        print('PASS Group 3-5: DEV_POLL_ONLY (7 PIDs + 00F1 dockBound), 0B:86 FS opcodes (0x10/11/12), frameSyncLocksFps 4-state')

        # Preset tables & FPS_PRESET_COUNT parity with legacy S3
        for start, end in [
            ('typedef struct { Byte bank', 'static int readFields('),
            ('static int presetIndex(', 'static int presetRollbackFailed'),
        ]:
            def section(d):
                body = (d / 'settings.c').read_text(encoding='utf8').replace('\r\n', '\n')
                return body[body.index(start):body.index(end, body.index(start))]
            require(section(DRIVER) == section(LEGACY), 'V3 preset definitions drifted')
        require(
            '#define FPS_PRESET_COUNT 8' in (DRIVER / 'settings.h').read_text(encoding='utf8').splitlines(),
            'FPS_PRESET_COUNT changed',
        )

        # Full 8,192 paired GET/SET + 20 write fault controls
        for d in (old, rc5):
            codec(d)
        count = 0
        for model, pid in PID.items():
            for addr in (k for grp in groups(model).values() for k in grp):
                key = tuple(int(x, 16) for x in addr.split(':'))
                for op in (GET, SET):
                    for v in range(256):
                        args = pid, op, key, v, 'ok'
                        require(exercise_pair(old, *args) == exercise_pair(rc5, *args), 'packet drift')
                        count += 1
            for scenario in [
                'once', 'busy', 'short-busy', 'standard-busy', 'echo',
                'wrong-address', 'wrong-value', 'bad-xor', 'drop', 'oversize',
            ]:
                args = pid, SET, (7, 66), 55, scenario
                require(exercise_pair(old, *args) == exercise_pair(rc5, *args), 'retry drift')
        print(f'PASS Group 6a: {count} paired GET/SET + 20 write fault controls identical to S3')

        # Channel integration (432 routes across V2/DAV4 result & tuned)
        total_routes = 0
        for m in PID:
            for v in ('result', 'tuned'):
                def new():
                    return Channel(m, v, rc5)
                framing(new)
                faults(new)
                n_prof = profiles(new, m, v)
                paths, hits = all_routes(new, m, v)
                total_routes += paths
                print(f'PASS Group 6b: {m} {v} ({n_prof} profiles, {paths} routes, {hits} special post hits)')
        require(total_routes == 432, f'unexpected route count: {total_routes}')

    rejects(lambda: rc5(None, 0xA5, SET, 7, 66, 55), 'closed', RuntimeError)
    # Re-verify stage7/stage8 still untouched after run
    check_stage7_stage8_untouched()
    print('PASS ALL: stage9 RC5 adapter 100% green (mock I/O only, no real hardware)')


if __name__ == '__main__':
    main()
