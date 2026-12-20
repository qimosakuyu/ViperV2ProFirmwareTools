"""Stage 10 V2 Pro Dev2 persistent 0B:86 + post-mode-tail replay Unicorn end-to-end verification.
Ports Viper V3 Pro v1.16.00 r4 architecture onto compacted Viper V2 Pro v2.01.01_r1 Dev2:
  - Lossless mode-table compaction via compact.pack('v2', ...) opens clean caves:
      M0 cave 0x2D7D8 (490 B) -> hook_0b86.thumb (0B:86 op=1/2/3/4 + 16-slot double-magic RAM table)
      M1 cave 0x2DA90 (492 B) -> replay_v2.thumb (post-mode-tail masked RMW replay)
  - 0x36D30: BL 0x37058 -> BL 0x2D7D8
  - 0x391A8: B.W 0x393C4 -> B.W 0x2DA90 (all 4 stock mode tables M0..M3 exit through 0x39176 -> 0x391A8)
Strictly read-only on stock updater. No USB/HID, no updater execution, no hardware claims.
"""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / 'stage3'), str(ROOT / 'stage2'), str(ROOT)]

import compact
from fullv2 import V2
import tables
from tables import ENTRIES, require
from v2.engine import BASE, load
from v2bus.probe import BUSY
from verify import find
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import UC_ARM_REG_R5

CAVE_HOOK_ADDR = 0x2D7D8
CAVE_HOOK_SIZE = 490
CAVE_REPLAY_ADDR = 0x2DA90
CAVE_REPLAY_SIZE = 492

HOOK_CALL_SITE = 0x36D30
STOCK_0B_HANDLER = 0x37058
REPLAY_TAIL_SITE = 0x391A8
STOCK_SPI_WRITE = 0x393C4

DISPATCH_ENTRY = 0x36CC4
PKT_ADDR = 0x20003594
REQ_FLAG = 0x20003048
PERSIST_RAM = 0x2001F000
PERSIST_MAGIC1 = 0x56323136  # "V216"
PERSIST_MAGIC2 = 0xA9CDCEC9  # ~PERSIST_MAGIC1
PERSIST_MAX = 16


def encode_bl(pc: int, target: int) -> bytes:
    delta = target - (pc + 4)
    require(-0x1000000 <= delta < 0x1000000 and delta % 2 == 0, 'BL out of range')
    u = delta & 0x1FFFFFF
    s = (u >> 24) & 1
    i1 = (u >> 23) & 1
    i2 = (u >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (u >> 12) & 0x3FF
    imm11 = (u >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0xD000 | (j1 << 13) | (1 << 12) | (j2 << 11) | imm11
    return struct.pack('<HH', hw1, hw2)


def encode_bw(pc: int, target: int) -> bytes:
    delta = target - (pc + 4)
    require(-0x1000000 <= delta < 0x1000000 and delta % 2 == 0, 'B.W out of range')
    u = delta & 0x1FFFFFF
    s = (u >> 24) & 1
    i1 = (u >> 23) & 1
    i2 = (u >> 22) & 1
    j1 = (~(i1 ^ s)) & 1
    j2 = (~(i2 ^ s)) & 1
    imm10 = (u >> 12) & 0x3FF
    imm11 = (u >> 1) & 0x7FF
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = 0x9000 | (j1 << 13) | (1 << 12) | (j2 << 11) | imm11
    return struct.pack('<HH', hw1, hw2)


def find_zig(zig_override: str | None = None) -> tuple[Path, dict]:
    candidates = []
    if zig_override:
        candidates.append(Path(zig_override))
    if os.environ.get('ZIG_EXE'):
        candidates.append(Path(os.environ['ZIG_EXE']))
    candidates.append(ROOT / '.compiler' / 'ziglang' / 'zig.exe')
    w = shutil.which('zig')
    if w:
        candidates.append(Path(w))
    for zig in candidates:
        if zig.is_file():
            cc_dir = zig.resolve().parent.parent
            env = dict(os.environ)
            env.setdefault('ZIG_GLOBAL_CACHE_DIR', str(cc_dir / 'cache'))
            env.setdefault('ZIG_LOCAL_CACHE_DIR', str(cc_dir / 'local'))
            return zig, env
    raise FileNotFoundError('zig executable not found (pass --zig, set ZIG_EXE, or add zig to PATH)')


def extract_symbol(raw: bytes, sym_name: bytes) -> bytes:
    require(raw[:6] == b'\x7fELF\x01\x01' and raw[16:20] == b'\x01\x00\x28\x00', 'not ARM ELF32 relocatable')
    off, = struct.unpack_from('<I', raw, 32)
    size, count, names = struct.unpack_from('<HHH', raw, 46)
    rows = [struct.unpack_from('<10I', raw, off + i * size) for i in range(count)]
    span = lambda i: raw[rows[i][4]:rows[i][4] + rows[i][5]]
    name = lambda i: span(names)[rows[i][0]:].split(b'\x00', 1)[0]
    idx, = [i for i in range(count) if name(i) == b'.text']
    require(not any(r[1] in (4, 9) and r[7] == idx and r[5] for r in rows), 'unresolved .text relocation')
    sym, = [i for i, r in enumerate(rows) if r[1] == 2]
    labels = span(rows[sym][6])
    entries = [
        v for k, v, n, flags, other, section in struct.iter_unpack('<IIIBBH', span(sym))
        if labels[k:].split(b'\x00', 1)[0] == sym_name and section == idx
    ]
    require(entries == [1], f'expected Thumb entry at .text+0 for {sym_name!r}, got {entries}')
    return span(idx)


def compile_blob(src_name: str, sym_name: bytes, limit: int, out_thumb: Path, zig_override: str | None = None) -> bytes:
    zig, env = find_zig(zig_override)
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        out_o = Path(tmp) / (src_name + '.o')
        subprocess.run(
            [
                str(zig), 'cc', '-target', 'thumb-freestanding-eabi',
                '-mcpu=cortex_m4', '-Oz', '-Wall', '-Wextra', '-Werror',
                '-fno-stack-protector', '-fno-unwind-tables',
                '-fno-asynchronous-unwind-tables', '-fno-jump-tables',
                '-c', src_name, '-o', str(out_o),
            ],
            cwd=HERE,
            env=env,
            check=True,
        )
        code = extract_symbol(out_o.read_bytes(), sym_name)
    require(len(code) <= limit, f'{src_name} too large: {len(code)} > {limit}')
    out_thumb.write_bytes(code)
    return code


def calc_xor(pkt: bytes) -> int:
    x = 0
    for i in range(2, 88):
        x ^= pkt[i]
    return x


def build_packet(cls: int, cmd: int, args: bytes, *, bad_xor: bool = False) -> bytes:
    pkt = bytearray(90)
    pkt[0] = 0x00  # status
    pkt[1] = 0x1F  # txid
    pkt[5] = len(args)
    pkt[6] = cls
    pkt[7] = cmd
    pkt[8:8 + len(args)] = args
    pkt[88] = calc_xor(pkt) ^ (1 if bad_xor else 0)
    return bytes(pkt)


def verify_xor(pkt: bytes) -> bool:
    return pkt[88] == calc_xor(pkt)


def make_board(image: bytes):
    b = V2(image, [{'address': '0x2dd54'}, {'address': '0x2e020'}])
    b.stop = 0x2DF38  # inside unused M2 free cave (0x2DD54..0x2DF3E)
    b.u.mem_map(PERSIST_RAM, 4096, UC_PROT_READ | UC_PROT_WRITE)

    def fix_epilogue_r5(u, addr, size, ctx):
        if addr == 0x36D3A:
            u.reg_write(UC_ARM_REG_R5, PKT_ADDR)

    b.u.hook_add(UC_HOOK_CODE, fix_epilogue_r5, begin=0x36D3A, end=0x36D3A)
    return b


def run_dispatch(b, pkt: bytes) -> bytes:
    b.u.mem_write(PKT_ADDR, pkt)
    b.byte(REQ_FLAG, 1)
    b.call(0, direct=DISPATCH_ENTRY)
    return bytes(b.u.mem_read(PKT_ADDR, 90))


def _resolve_stock_exe(cli_val: str | None) -> Path:
    if cli_val:
        return Path(cli_val)
    if os.environ.get('VIPER_V2_STOCK'):
        return Path(os.environ['VIPER_V2_STOCK'])
    if os.environ.get('RAZER_STOCK_DIR'):
        cand = Path(os.environ['RAZER_STOCK_DIR']) / 'ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe'
        if cand.is_file():
            return cand
    return find('VIPER_V2_STOCK', 'ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe')


def main():
    ap = argparse.ArgumentParser(description='Offline Unicorn 10/10 verification for Viper V2 Pro 0B:86 + replay')
    ap.add_argument('--official', default=None, help='Path to official Viper V2 Pro v2.01.01_r1 updater EXE')
    ap.add_argument('--zig', default=None, help='Path to zig executable (or set ZIG_EXE)')
    args = ap.parse_args()

    v2_exe = _resolve_stock_exe(args.official)
    stock = load(v2_exe)

    # 0. Lossless mode-table compaction so M0 (0x2D7D8, 490B) and M1 (0x2DA90, 492B) caves are genuine zero caves
    logs = [tables.trace('v2', stock, m) for m in range(4)]
    compacted, windows = compact.pack('v2', stock, logs, stock)
    require(int(windows[0]['gap'], 16) == CAVE_HOOK_ADDR and windows[0]['spare'] == CAVE_HOOK_SIZE, f'M0 cave drift: {windows[0]}')
    require(int(windows[1]['gap'], 16) == CAVE_REPLAY_ADDR and windows[1]['spare'] == CAVE_REPLAY_SIZE, f'M1 cave drift: {windows[1]}')

    hook_off = CAVE_HOOK_ADDR - BASE
    replay_off = CAVE_REPLAY_ADDR - BASE
    call_off = HOOK_CALL_SITE - BASE
    tail_off = REPLAY_TAIL_SITE - BASE

    require(compacted[hook_off:hook_off + CAVE_HOOK_SIZE] == bytes(CAVE_HOOK_SIZE), 'M0 cave not zero-filled')
    require(compacted[replay_off:replay_off + CAVE_REPLAY_SIZE] == bytes(CAVE_REPLAY_SIZE), 'M1 cave not zero-filled')
    require(compacted[call_off:call_off + 4] == encode_bl(HOOK_CALL_SITE, STOCK_0B_HANDLER), '0x36D30 instruction drift')
    require(compacted[tail_off:tail_off + 4] == encode_bw(REPLAY_TAIL_SITE, STOCK_SPI_WRITE), '0x391A8 instruction drift')

    hook_code = compile_blob('hook_0b86.c', b'overlay', CAVE_HOOK_SIZE, HERE / 'hook_0b86.thumb', args.zig)
    replay_code = compile_blob('replay_v2.c', b'post_mode_tail', CAVE_REPLAY_SIZE, HERE / 'replay_v2.thumb', args.zig)
    print(f'COMPILED hook_0b86.c (-Oz): {len(hook_code)}/{CAVE_HOOK_SIZE} B sha256={sha256(hook_code).hexdigest()}')
    print(f'COMPILED replay_v2.c (-Oz): {len(replay_code)}/{CAVE_REPLAY_SIZE} B sha256={sha256(replay_code).hexdigest()}')

    patched = bytearray(compacted)
    patched[hook_off:hook_off + len(hook_code)] = hook_code
    patched[replay_off:replay_off + len(replay_code)] = replay_code
    patched[call_off:call_off + 4] = encode_bl(HOOK_CALL_SITE, CAVE_HOOK_ADDR)
    patched[tail_off:tail_off + 4] = encode_bw(REPLAY_TAIL_SITE, CAVE_REPLAY_ADDR)
    patched = bytes(patched)

    b = make_board(patched)
    b.data[(7, 0x42)] = 0x11
    b.data[(0, 0x40)] = 0x22

    # Case 1: 0B:86 op=1 WRITE 07:42=0x55 -> SPI write + readback + double-magic RAM persist
    rep = run_dispatch(b, build_packet(0x0B, 0x86, bytes([1, 7, 0x42, 0x55])))
    require(rep[0] == 2 and rep[8] == 0xAA and rep[9:12] == bytes([7, 0x42, 0x55]), f'write reply bad: {rep[:14].hex()}')
    require(verify_xor(rep) and b.peek(REQ_FLAG) == 0 and b.page == 0, 'write post-state bad')
    require(b.data[(7, 0x42)] == 0x55, 'sensor value not written')
    require(
        b.trace == [('write', 0, 127, 7), ('write', 7, 0x42, 0x55), ('read', 7, 0x42, 0x55), ('write', 7, 127, 0)],
        f'unexpected write SPI trace: {b.trace}',
    )
    m1, m2, cnt, rec0 = struct.unpack('<4I', bytes(b.u.mem_read(PERSIST_RAM, 16)))
    require(m1 == PERSIST_MAGIC1 and m2 == PERSIST_MAGIC2 and cnt == 1 and rec0 == 0x00074255,
            f'persist RAM mismatch: {hex(m1)} {hex(m2)} {cnt} {hex(rec0)}')
    print('PASS Case 1: 0B:86 op=1 WRITE 07:42=0x55 via 0x36CC4 (status=2, 0xAA, valid XOR, page=0, double-magic RAM persisted)')

    # Case 2: 0B:86 op=2 READ (bank 7 + bank 0 no-bank-switch) -> never persisted
    rep = run_dispatch(b, build_packet(0x0B, 0x86, bytes([2, 7, 0x42, 0])))
    require(rep[0] == 2 and rep[8] == 0xAA and rep[9:12] == bytes([7, 0x42, 0x55]) and verify_xor(rep), 'read bank 7 failed')
    require(b.trace == [('write', 0, 127, 7), ('read', 7, 0x42, 0x55), ('write', 7, 127, 0)] and b.page == 0, 'read bank 7 trace')

    rep0 = run_dispatch(b, build_packet(0x0B, 0x86, bytes([2, 0, 0x40, 0])))
    require(rep0[0] == 2 and rep0[8] == 0xAA and rep0[9:12] == bytes([0, 0x40, 0x22]) and verify_xor(rep0), 'read bank 0 failed')
    require(b.trace == [('read', 0, 0x40, 0x22)] and b.page == 0, 'read bank 0 should skip 0x7F')
    _, _, cnt_after_read = struct.unpack('<3I', bytes(b.u.mem_read(PERSIST_RAM, 12)))
    require(cnt_after_read == 1, 'op=2 READ should not persist into RAM table')
    print('PASS Case 2: 0B:86 op=2 READ (bank 7 + bank 0 no-bank-switch, never persisted)')

    # Case 3: 0B:86 BUSY gate (0x20003316 = 1) -> status=3, 0xBB, 0 SPI TX
    b.byte(BUSY, 1)
    rep_busy = run_dispatch(b, build_packet(0x0B, 0x86, bytes([1, 7, 0x42, 0x66])))
    b.byte(BUSY, 0)
    require(rep_busy[0] == 3 and rep_busy[8] == 0xBB and verify_xor(rep_busy) and not b.trace, f'busy failed: {rep_busy[:14].hex()}')
    require(b.data[(7, 0x42)] == 0x55, 'busy mutated sensor')
    print('PASS Case 3: 0B:86 BUSY gate (status=3, 0xBB, valid XOR, 0 SPI TX)')

    # Case 4: Invalid inputs -> status=5, 0 SPI TX
    bad_inputs = [
        bytes([1, 7, 0x42]),              # len=3
        bytes([1, 7, 0x42, 0x55, 0]),     # len=5
        bytes([0, 7, 0x42, 0x55]),        # op=0
        bytes([5, 7, 0x42, 0x55]),        # op=5
        bytes([1, 0x19, 0x42, 0x55]),     # bank > 0x18
        bytes([1, 0, 0x7F, 0x07]),        # reg=0x7F blocked
        bytes([1, 0, 0x80, 0x01]),        # reg>=0x80 blocked
        bytes([2, 7, 0x42, 0x01]),        # read with val!=0
    ]
    for args in bad_inputs:
        r_bad = run_dispatch(b, build_packet(0x0B, 0x86, args))
        require(r_bad[0] == 5 and verify_xor(r_bad) and not b.trace, f'bad input accepted: {args.hex()} -> st={r_bad[0]}')
    print(f'PASS Case 4: {len(bad_inputs)} invalid 0B:86 inputs rejected (status=5, 0 SPI TX)')

    # Case 5: Bad XOR packet -> rejected at 0x36CE2 before entering hook
    r_xor = run_dispatch(b, build_packet(0x0B, 0x86, bytes([1, 7, 0x42, 0x77]), bad_xor=True))
    require(r_xor[0] == 3 and not b.trace and b.data[(7, 0x42)] == 0x55, 'bad XOR not rejected')
    print('PASS Case 5: bad XOR packet rejected at 0x36CE2 (status=3, 0 SPI TX)')

    # Case 6: op=4 QUERY & op=3 CLEAR
    rq1 = run_dispatch(b, build_packet(0x0B, 0x86, bytes([4, 0, 0, 0])))
    require(rq1[0] == 2 and rq1[8] == 0xAA and rq1[11] == 1 and verify_xor(rq1) and not b.trace, f'query1 failed: {rq1[:14].hex()}')
    rclr = run_dispatch(b, build_packet(0x0B, 0x86, bytes([3, 0, 0, 0])))
    require(rclr[0] == 2 and rclr[8] == 0xAA and rclr[11] == 0 and verify_xor(rclr) and not b.trace, f'clear failed: {rclr[:14].hex()}')
    rq0 = run_dispatch(b, build_packet(0x0B, 0x86, bytes([4, 0, 0, 0])))
    require(rq0[0] == 2 and rq0[8] == 0xAA and rq0[11] == 0 and verify_xor(rq0) and not b.trace, f'query0 failed: {rq0[:14].hex()}')
    print('PASS Case 6: 0B:86 op=4 QUERY (1->0) & op=3 CLEAR (status=2, 0xAA, 0 SPI TX)')

    # Case 7: Mode-switch persistence & masked RMW replay across ALL 4 compacted stock modes (M0..M3)
    overrides = [
        (0x06, 0x53, 0x02),  # 20K FPS (full byte)
        (0x05, 0x44, 0x45),  # CPI downshift bit 6 (mask 0x40)
        (0x0D, 0x48, 0x01),  # Motion Sync bit 0 (mask 0x01)
        (0x06, 0x6B, 0x20),  # Deadzone bits 0..5 (mask 0x3F)
        (0x0D, 0x4F, 0x83),  # High-DPI bits 0,1,7 (mask 0x83)
        (0x00, 0x40, 0x80),  # Sensor sleep bit 7 (mask 0x80)
    ]
    for bank, reg, val in overrides:
        rw = run_dispatch(b, build_packet(0x0B, 0x86, bytes([1, bank, reg, val])))
        require(rw[0] == 2 and rw[8] == 0xAA and rw[9:12] == bytes([bank, reg, val]), f'override write failed: {bank:02x}:{reg:02x}')
    rq6 = run_dispatch(b, build_packet(0x0B, 0x86, bytes([4, 0, 0, 0])))
    require(rq6[0] == 2 and rq6[11] == 6, f'expected 6 overrides, got {rq6[11]}')

    for mode_idx, mode_entry in enumerate(ENTRIES['v2']):
        # Pre-seed untouched bits so masked RMW preservation is explicitly verified
        b.data[(0x0D, 0x48)] = 0xAA  # bit 0 = 0, upper bits = 0xAA -> after mask 0x01 with 0x01 => 0xAB
        b.data[(0x0D, 0x4F)] = 0x7C  # bits 2..6 = 0x7C -> after mask 0x83 with 0x83 => 0xFF
        b.data[(0x00, 0x40)] = 0x55  # bits 0..6 = 0x55 -> after mask 0x80 with 0x80 => 0xD5
        b.data[(0x00, 0x47)] = 0x00  # verify stock 00:47=1 still executes
        b.call(0, direct=mode_entry)
        require(b.data[(0x00, 0x47)] == 0x01, f'M{mode_idx}: stock 00:47=1 missing')
        require(b.data[(0x06, 0x53)] == 0x02, f'M{mode_idx}: 06:53=02 did not survive mode switch (got {b.data[(0x06, 0x53)]:#x})')
        require((b.data[(0x05, 0x44)] & 0x40) == 0x40 and (b.data[(0x05, 0x44)] & 0xBF) == 0x05,
                f'M{mode_idx}: 05:44 masked RMW bad (got {b.data[(0x05, 0x44)]:#x})')
        require(b.data[(0x0D, 0x48)] == 0xAB, f'M{mode_idx}: 0D:48 masked RMW clobbered bits (got {b.data[(0x0D, 0x48)]:#x})')
        # Note: stock M0..M3 tables write 06:6B with upper bits 0x00 before tail; masked RMW preserves stock bits 6..7 and sets 0..5=0x20
        require((b.data[(0x06, 0x6B)] & 0x3F) == 0x20 and (b.data[(0x06, 0x6B)] & 0xC0) == 0x00,
                f'M{mode_idx}: 06:6B masked RMW bad (got {b.data[(0x06, 0x6B)]:#x})')
        require(b.data[(0x0D, 0x4F)] == 0xFF, f'M{mode_idx}: 0D:4F masked RMW clobbered bits (got {b.data[(0x0D, 0x4F)]:#x})')
        require((b.data[(0x00, 0x40)] & 0x80) == 0x80 and (b.data[(0x00, 0x40)] & 0x7F) == (0x03, 0x03, 0x54, 0x55)[mode_idx], f'M{mode_idx}: 00:40 masked RMW bad (got {b.data[(0x00, 0x40)]:#x})')
        require(b.page == 0, f'M{mode_idx}: bank 0 not restored (page={b.page})')
    print('PASS Case 7: All 4 compacted modes (M0..M3) -> 0x39176 -> post_mode_tail replay 6 overrides with exact masked RMW & page=0')

    # Case 8: op=3 CLEAR stops replay -> next mode switch M1 restores stock 06:53=0x03
    rclr2 = run_dispatch(b, build_packet(0x0B, 0x86, bytes([3, 0, 0, 0])))
    require(rclr2[0] == 2 and rclr2[8] == 0xAA and rclr2[11] == 0, 'clear2 failed')
    b.call(0, direct=ENTRIES['v2'][1])  # M1 stock sets 06:53=0x03
    require(b.data[(0x06, 0x53)] == 0x03 and b.data[(0x00, 0x47)] == 0x01 and b.page == 0,
            f'M1 after clear did not restore stock 06:53=03 (got {b.data[(0x06, 0x53)]:#x})')
    print('PASS Case 8: op=3 CLEAR disables replay cleanly (M1 restores stock 06:53=0x03)')

    # Case 9: 16-slot capacity limit -> 17th new key returns status=3, 0xEE; updating existing key succeeds
    for i in range(PERSIST_MAX):
        rw = run_dispatch(b, build_packet(0x0B, 0x86, bytes([1, 0x06, 0x40 + i, 0x10 + i])))
        require(rw[0] == 2 and rw[8] == 0xAA, f'slot {i} failed: {rw[:14].hex()}')
    rq16 = run_dispatch(b, build_packet(0x0B, 0x86, bytes([4, 0, 0, 0])))
    require(rq16[0] == 2 and rq16[11] == PERSIST_MAX, f'expected 16, got {rq16[11]}')

    rfull = run_dispatch(b, build_packet(0x0B, 0x86, bytes([1, 0x06, 0x70, 0x99])))
    require(rfull[0] == 3 and rfull[8] == 0xEE and verify_xor(rfull) and not b.trace, f'17th key not 0xEE: {rfull[:14].hex()}')

    rupd = run_dispatch(b, build_packet(0x0B, 0x86, bytes([1, 0x06, 0x40, 0x77])))
    require(rupd[0] == 2 and rupd[8] == 0xAA and rupd[11] == 0x77 and verify_xor(rupd), f'upsert on full table failed: {rupd[:14].hex()}')
    rq16b = run_dispatch(b, build_packet(0x0B, 0x86, bytes([4, 0, 0, 0])))
    require(rq16b[0] == 2 and rq16b[11] == PERSIST_MAX, 'upsert changed count')
    print('PASS Case 9: 16-slot full table returns status=3/0xEE (0 SPI TX) while existing-key upsert succeeds')

    # Case 10: Stock 0x0B regression byte-for-byte identical to unmodified ROM
    stock_cmds = [
        ('0B:80', 0x80, bytes(4)),
        ('0B:83', 0x83, bytes([0, 4, 0, 0])),
        ('0B:85', 0x85, bytes([0, 4]) + bytes(9)),
        ('0B:8E', 0x8E, bytes(6)),
        ('0B:8C(unsupported)', 0x8C, bytes(4)),
    ]
    for name, cmd, args in stock_cmds:
        bs = make_board(stock)
        bp = make_board(patched)
        for board in (bs, bp):
            board.byte(0x20003046, 1)
            board.byte(0x2000311A, 4)
            board.byte(0x20003302, 5)
            board.byte(0x20003303, 2)
        pkt = build_packet(0x0B, cmd, args)
        rs = run_dispatch(bs, pkt)
        rp = run_dispatch(bp, pkt)
        require(rs == rp and bs.trace == bp.trace, f'stock {name} regression drift!')
    print(f'PASS Case 10: {len(stock_cmds)} stock 0x0B commands byte-for-byte identical to unmodified ROM')
    print('PASS ALL STAGE 10 V2 DISPATCH (10/10): 100% green (offline Unicorn simulation only, no real hardware)')


if __name__ == '__main__':
    main()
