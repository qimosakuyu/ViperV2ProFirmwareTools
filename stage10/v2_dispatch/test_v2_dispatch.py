"""Stage 10 V2 Pro Dev2 top-level 0x36CC4 dispatcher Unicorn end-to-end verification.
Strictly read-only on stock updater. No USB/HID, no updater execution, no hardware claims.
"""
from hashlib import sha256
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / 'stage3'), str(ROOT / 'stage2'), str(ROOT)]

from build_core import extract
from fullv2 import V2
from tables import require
from v2.engine import BASE, load
from v2bus.probe import BUSY
from verify import find
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import UC_ARM_REG_R5

CAVE_ADDR = 0x2D7D8
CAVE_SIZE = 490
HOOK_CALL_SITE = 0x36D30
DISPATCH_ENTRY = 0x36CC4
PKT_ADDR = 0x20003594
REQ_FLAG = 0x20003048
SAFE_RAM = 0x2001F000
SAFE_MAGIC = 0x56323836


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


def compile_hook() -> bytes:
    cc = ROOT / '.compiler'
    env = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(cc / 'cache'), ZIG_LOCAL_CACHE_DIR=str(cc / 'local'))
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        out = Path(tmp) / 'hook_0b86.o'
        subprocess.run(
            [
                str(cc / 'ziglang' / 'zig.exe'), 'cc', '-target', 'thumb-freestanding-eabi',
                '-mcpu=cortex_m4', '-Os', '-Wall', '-Wextra', '-Werror',
                '-fno-stack-protector', '-fno-unwind-tables',
                '-fno-asynchronous-unwind-tables', '-fno-jump-tables',
                '-c', 'hook_0b86.c', '-o', str(out),
            ],
            cwd=HERE,
            env=env,
            check=True,
        )
        code = extract(out.read_bytes())
    require(len(code) <= CAVE_SIZE, f'hook too large: {len(code)} > {CAVE_SIZE}')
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
    b = V2(image, [{'address': '0x2da90'}, {'address': '0x2dd54'}])
    b.stop = 0x2D9C0
    b.u.mem_map(SAFE_RAM, 4096, UC_PROT_READ | UC_PROT_WRITE)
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


def main():
    v2_exe = find('VIPER_V2_STOCK', os.environ.get('VIPER_V2_STOCK', 'ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe'))
    stock = load(v2_exe)

    cave_off = CAVE_ADDR - BASE
    call_off = HOOK_CALL_SITE - BASE
    require(stock[call_off:call_off + 4] == encode_bl(HOOK_CALL_SITE, 0x37058), '0x36D30 instruction drift')

    hook_code = compile_hook()
    print(f'COMPILED hook_0b86.c (-Os): {len(hook_code)}/{CAVE_SIZE} B sha256={sha256(hook_code).hexdigest()}')

    patched = bytearray(stock)
    patched[cave_off:cave_off + len(hook_code)] = hook_code
    patched[call_off:call_off + 4] = encode_bl(HOOK_CALL_SITE, CAVE_ADDR)
    patched = bytes(patched)

    b = make_board(patched)
    b.data[(7, 0x42)] = 0x11
    b.data[(0, 0x40)] = 0x22

    # 1. 0B:86 Write bank 7 reg 0x42 = 0x55
    rep = run_dispatch(b, build_packet(0x0B, 0x86, bytes([1, 7, 0x42, 0x55])))
    require(rep[0] == 2 and rep[8] == 0xAA and rep[9:12] == bytes([7, 0x42, 0x55]), f'write reply bad: {rep[:14].hex()}')
    require(verify_xor(rep) and b.peek(REQ_FLAG) == 0 and b.page == 0, 'write post-state bad')
    require(b.data[(7, 0x42)] == 0x55, 'sensor value not written')
    require(
        b.trace == [('write', 0, 127, 7), ('write', 7, 0x42, 0x55), ('read', 7, 0x42, 0x55), ('write', 7, 127, 0)],
        f'unexpected write SPI trace: {b.trace}',
    )
    magic, cnt, last_rec = struct.unpack('<3I', bytes(b.u.mem_read(SAFE_RAM, 12)))
    require(magic == SAFE_MAGIC and cnt == 1 and last_rec == 0x00074255, f'safe RAM mismatch: {hex(magic)} {cnt} {hex(last_rec)}')
    print('PASS Case 1: 0B:86 write 07:42=0x55 via 0x36CC4 (status=2, 0xAA, valid XOR, page=0, safe RAM logged)')

    # 2. 0B:86 Read bank 7 reg 0x42 & bank 0 reg 0x40
    rep = run_dispatch(b, build_packet(0x0B, 0x86, bytes([2, 7, 0x42, 0])))
    require(rep[0] == 2 and rep[8] == 0xAA and rep[9:12] == bytes([7, 0x42, 0x55]) and verify_xor(rep), 'read bank 7 failed')
    require(b.trace == [('write', 0, 127, 7), ('read', 7, 0x42, 0x55), ('write', 7, 127, 0)] and b.page == 0, 'read bank 7 trace')

    rep0 = run_dispatch(b, build_packet(0x0B, 0x86, bytes([2, 0, 0x40, 0])))
    require(rep0[0] == 2 and rep0[8] == 0xAA and rep0[9:12] == bytes([0, 0x40, 0x22]) and verify_xor(rep0), 'read bank 0 failed')
    require(b.trace == [('read', 0, 0x40, 0x22)] and b.page == 0, 'read bank 0 should skip 0x7F')
    print('PASS Case 2: 0B:86 reads (bank 7 + bank 0 no-bank-switch) via 0x36CC4')

    # 3. 0B:86 BUSY (0x20003316 = 1) -> status=3, args[0]=0xBB, 0 SPI transfers
    b.byte(BUSY, 1)
    rep_busy = run_dispatch(b, build_packet(0x0B, 0x86, bytes([1, 7, 0x42, 0x66])))
    b.byte(BUSY, 0)
    require(rep_busy[0] == 3 and rep_busy[8] == 0xBB and verify_xor(rep_busy) and not b.trace, f'busy failed: {rep_busy[:14].hex()}')
    require(b.data[(7, 0x42)] == 0x55, 'busy mutated sensor')
    print('PASS Case 3: 0B:86 BUSY gate (status=3, 0xBB, valid XOR, 0 SPI TX)')

    # 4. 0B:86 Invalid inputs -> status=5, 0 SPI transfers
    bad_inputs = [
        bytes([1, 7, 0x42]),              # len=3
        bytes([1, 7, 0x42, 0x55, 0]),     # len=5
        bytes([0, 7, 0x42, 0x55]),        # op=0
        bytes([3, 7, 0x42, 0x55]),        # op=3
        bytes([1, 0x19, 0x42, 0x55]),     # bank > 0x18
        bytes([1, 0, 0x7F, 0x07]),        # reg=0x7F blocked
        bytes([1, 0, 0x80, 0x01]),        # reg>=0x80 blocked
        bytes([2, 7, 0x42, 0x01]),        # read with val!=0
    ]
    for args in bad_inputs:
        r_bad = run_dispatch(b, build_packet(0x0B, 0x86, args))
        require(r_bad[0] == 5 and verify_xor(r_bad) and not b.trace, f'bad input accepted: {args.hex()} -> st={r_bad[0]}')
    print(f'PASS Case 4: {len(bad_inputs)} invalid 0B:86 inputs rejected (status=5, 0 SPI TX)')

    # 5. Bad XOR packet -> rejected by stock 0x36CE2 with status=3 before entering hook
    r_xor = run_dispatch(b, build_packet(0x0B, 0x86, bytes([1, 7, 0x42, 0x77]), bad_xor=True))
    require(r_xor[0] == 3 and not b.trace and b.data[(7, 0x42)] == 0x55, 'bad XOR not rejected')
    print('PASS Case 5: bad XOR packet rejected at 0x36CE2 (status=3, 0 SPI TX)')

    # 6. Stock 0x0B regression: compare stock ROM vs patched ROM byte-for-byte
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
    print(f'PASS Case 6: {len(stock_cmds)} stock 0x0B commands byte-for-byte identical to unmodified ROM')
    print('PASS ALL STAGE 10 V2 DISPATCH: 100% green (offline Unicorn simulation only, no real hardware)')


if __name__ == '__main__':
    main()
