"""Offline builder & verifier for Viper V2 Pro (v2.01.01_r1) persistent 0B:86 + replay SFX candidate.
Mirrors the V3 Pro v1.16.00 r4 packaging flow:
  - Reads an unmodified stock ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe
  - Losslessly compacts all 4 stock mode tables (M0..M3) via compact.pack('v2', ...)
    so M0 cave 0x2D7D8 (490 B) and M1 cave 0x2DA90 (492 B) are genuine zero-filled caves
  - Installs verified hook_0b86.thumb (486/490 B) at 0x2D7D8 and replay_v2.thumb (206/492 B) at 0x2DA90
  - Patches 0x36D30 (BL 0x2D7D8), 0x391A8 (B.W 0x2DA90), and bumps DevFWVer2 (2.01.01 -> 2.99.00)
  - Strips Authenticode cert table, updates SFX ZIP length, recomputes PE CheckSum
  - Re-reads and verifies ZIP CRC, DevFWVer2, Dev1 integrity, and Dev2 patched image exact match
Does NOT run the updater, does NOT touch hardware, and refuses to overwrite official input.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
from pathlib import Path
import struct
import sys
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / 'stage3'), str(ROOT / 'stage2'), str(ROOT)]

import compact
import tables
from build_v2_rollback_offline import (
    EXPECTED_DEV2_SHA256,
    OFFICIAL_EXE_SHA256,
    ZIP_LEN_OFFSET,
    ZIP_START_OFFSET,
    calc_pe_checksum,
    decode_ihex,
    parse_dotnet_resources,
    repack_and_verify_sfx,
)
from tables import require
from test_v2_dispatch import (
    CAVE_HOOK_ADDR,
    CAVE_HOOK_SIZE,
    CAVE_REPLAY_ADDR,
    CAVE_REPLAY_SIZE,
    HOOK_CALL_SITE,
    REPLAY_TAIL_SITE,
    STOCK_0B_HANDLER,
    STOCK_SPI_WRITE,
    compile_blob,
    encode_bl,
    encode_bw,
)
from v2.engine import BASE, SIZE

EXPECTED_HOOK_SHA256 = '3927a4bf36516c88c9240ba60028c36b9334389ef7840ab440bbc4e8f57b92e5'
EXPECTED_REPLAY_SHA256 = '1402bc35888a9e3b96675e549e83a88d1946e4593232d36c66d7ee52d164500e'
UPGRADE_GATE_VER = '2.99.00'


def load_or_compile_blob(thumb_name: str, src_name: str, sym_name: bytes, limit: int, expected_sha: str) -> bytes:
    thumb_path = HERE / thumb_name
    if thumb_path.is_file():
        code = thumb_path.read_bytes()
    else:
        code = compile_blob(src_name, sym_name, limit, thumb_path)
    require(len(code) <= limit, f'{thumb_name} too large: {len(code)} > {limit}')
    require(hashlib.sha256(code).hexdigest() == expected_sha, f'{thumb_name} SHA-256 mismatch')
    return code


def format_ihex_record(addr: int, kind: int, payload: bytes) -> str:
    rec = bytes([len(payload), (addr >> 8) & 0xFF, addr & 0xFF, kind]) + payload
    csum = (-sum(rec)) & 0xFF
    return ':' + (rec + bytes([csum])).hex().upper()


def patch_dotnet_resources_ihex_in_place(res_bytes: bytes, base_va: int, dev2_patched: bytes, new_gate_ver: str) -> bytes:
    entries = parse_dotnet_resources(res_bytes)
    dev2_ver = entries['DevFWVer2']
    require(dev2_ver['val'] == '2.01.01' and len(new_gate_ver) == dev2_ver['str_len'], 'gate ver length mismatch')

    old_items = sorted(
        (int(k[len('Dev2FWLine'):]), entries[k])
        for k in entries
        if k.startswith('Dev2FWLine') and k[len('Dev2FWLine'):].isdigit()
    )
    res_mut = bytearray(res_bytes)
    so = dev2_ver['str_offset']
    res_mut[so:so + len(new_gate_ver)] = new_gate_ver.encode('utf-8')

    cur_base = 0
    patched_lines = 0
    for _, ent in old_items:
        line = ent['val']
        s = line.strip()
        require(s.startswith(':'), f'Invalid Intel HEX prefix: {s[:20]}')
        rec = bytes.fromhex(s[1:])
        require(len(rec) >= 5 and len(rec) == 5 + rec[0] and (sum(rec) & 0xFF) == 0, f'Invalid Intel HEX record: {s[:20]}')
        n, addr, kind, payload = rec[0], int.from_bytes(rec[1:3], 'big'), rec[3], rec[4:-1]
        if kind == 2:
            cur_base = int.from_bytes(payload, 'big') << 4
            continue
        if kind == 4:
            cur_base = int.from_bytes(payload, 'big') << 16
            continue
        if kind != 0:
            continue
        va = cur_base + addr
        if base_va <= va < base_va + len(dev2_patched):
            new_payload = dev2_patched[va - base_va:va - base_va + n]
            if new_payload != payload:
                new_line = format_ihex_record(addr, 0, new_payload)
                require(len(new_line) == ent['str_len'], 'HEX line length mismatch')
                res_mut[ent['str_offset']:ent['str_offset'] + ent['str_len']] = new_line.encode('ascii')
                patched_lines += 1
    require(patched_lines > 0, 'no Dev2FWLine patched')
    return bytes(res_mut)


def build_v2_livehook_offline(official_exe: Path, output_exe: Path, force: bool = False) -> dict:
    require(official_exe.is_file(), f'Official EXE not found: {official_exe}')
    require(official_exe.resolve() != output_exe.resolve(), 'Refusing to overwrite official EXE')
    if output_exe.exists() and not force:
        raise FileExistsError(f'Output exists: {output_exe}')

    raw = official_exe.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == OFFICIAL_EXE_SHA256, 'Official V2 EXE SHA-256 mismatch')

    orig_zip_len, = struct.unpack_from('<Q', raw, ZIP_LEN_OFFSET)
    old_zip = zipfile.ZipFile(io.BytesIO(raw[ZIP_START_OFFSET:ZIP_START_OFFSET + orig_zip_len]), 'r')
    res_bytes = old_zip.read('DeviceUpdater.resources')
    entries = parse_dotnet_resources(res_bytes)

    off_dev1 = decode_ihex(entries, 'Dev1FWLine')
    off_dev2 = decode_ihex(entries, 'Dev2FWLine')
    require(len(off_dev2) == SIZE and hashlib.sha256(off_dev2).hexdigest() == EXPECTED_DEV2_SHA256, 'Official Dev2 SHA-256 mismatch')

    # Losslessly compact M0..M3 mode tables BEFORE placing blobs into caves
    logs = [tables.trace('v2', off_dev2, m) for m in range(4)]
    compacted, windows = compact.pack('v2', off_dev2, logs, off_dev2)
    require(int(windows[0]['gap'], 16) == CAVE_HOOK_ADDR and windows[0]['spare'] == CAVE_HOOK_SIZE, f'M0 cave drift: {windows[0]}')
    require(int(windows[1]['gap'], 16) == CAVE_REPLAY_ADDR and windows[1]['spare'] == CAVE_REPLAY_SIZE, f'M1 cave drift: {windows[1]}')

    hook_code = load_or_compile_blob('hook_0b86.thumb', 'hook_0b86.c', b'overlay', CAVE_HOOK_SIZE, EXPECTED_HOOK_SHA256)
    replay_code = load_or_compile_blob('replay_v2.thumb', 'replay_v2.c', b'post_mode_tail', CAVE_REPLAY_SIZE, EXPECTED_REPLAY_SHA256)

    dev2_mut = bytearray(compacted)
    hook_off = CAVE_HOOK_ADDR - BASE
    replay_off = CAVE_REPLAY_ADDR - BASE
    call_off = HOOK_CALL_SITE - BASE
    tail_off = REPLAY_TAIL_SITE - BASE

    require(dev2_mut[hook_off:hook_off + CAVE_HOOK_SIZE] == bytes(CAVE_HOOK_SIZE), 'M0 cave not zero-filled')
    require(dev2_mut[replay_off:replay_off + CAVE_REPLAY_SIZE] == bytes(CAVE_REPLAY_SIZE), 'M1 cave not zero-filled')
    require(dev2_mut[call_off:call_off + 4] == encode_bl(HOOK_CALL_SITE, STOCK_0B_HANDLER), '0x36D30 drift')
    require(dev2_mut[tail_off:tail_off + 4] == encode_bw(REPLAY_TAIL_SITE, STOCK_SPI_WRITE), '0x391A8 drift')

    dev2_mut[hook_off:hook_off + len(hook_code)] = hook_code
    dev2_mut[replay_off:replay_off + len(replay_code)] = replay_code
    dev2_mut[call_off:call_off + 4] = encode_bl(HOOK_CALL_SITE, CAVE_HOOK_ADDR)
    dev2_mut[tail_off:tail_off + 4] = encode_bw(REPLAY_TAIL_SITE, CAVE_REPLAY_ADDR)
    dev2_patched = bytes(dev2_mut)

    new_res = patch_dotnet_resources_ihex_in_place(res_bytes, BASE, dev2_patched, UPGRADE_GATE_VER)

    rb, rb_dev2 = repack_and_verify_sfx(
        raw[:ZIP_START_OFFSET], old_zip, new_res, output_exe, UPGRADE_GATE_VER, off_dev1, dev2_patched
    )
    diffs = [i for i in range(len(off_dev2)) if off_dev2[i] != rb_dev2[i]]

    return {
        'output_exe': str(output_exe),
        'size': len(rb),
        'sha256': hashlib.sha256(rb).hexdigest(),
        'dev1_sha256': hashlib.sha256(off_dev1).hexdigest(),
        'dev2_patched_sha256': hashlib.sha256(rb_dev2).hexdigest(),
        'hook_sha256': hashlib.sha256(hook_code).hexdigest(),
        'replay_sha256': hashlib.sha256(replay_code).hexdigest(),
        'diff_bytes': len(diffs),
        'gate_ver': UPGRADE_GATE_VER,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--official', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--force', action='store_true')
    args = ap.parse_args()
    res = build_v2_livehook_offline(args.official, args.out, force=args.force)
    for k, v in res.items():
        print(f'{k}={v}')


if __name__ == '__main__':
    main()
