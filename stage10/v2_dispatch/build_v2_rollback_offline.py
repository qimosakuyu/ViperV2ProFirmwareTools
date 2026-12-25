"""Offline builder & verifier for Viper V2 Pro (v2.01.01_r1) stock rollback SFX candidate.
Does NOT run the updater, does NOT touch hardware, and refuses to overwrite the official input.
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
sys.path[:0] = [str(ROOT / 'stage3'), str(ROOT)]

from tables import require

OFFICIAL_EXE_SHA256 = '7960d9ea4ff60f59de92c632bd86a92aee5714c908bf75361323eb07f2467626'
EXPECTED_DEV2_SHA256 = '640ac07964f9698f64c81281608d8c90eddff3b38c48238bf7ece73ed67c8acf'
ZIP_LEN_OFFSET = 0x1FA35
ZIP_START_OFFSET = 0x1FA3D


def read_7bit_int(data: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')
        if shift >= 35:
            raise ValueError('Invalid 7-bit encoded integer')


def parse_dotnet_resources(res_bytes: bytes) -> dict:
    magic, = struct.unpack_from('<I', res_bytes, 0)
    require(magic == 0xBEEFCACE, f'Invalid .resources magic: 0x{magic:08X}')
    _, header_size = struct.unpack_from('<II', res_bytes, 4)
    pos = 12 + header_size
    _, num_res, num_types = struct.unpack_from('<III', res_bytes, pos)
    pos += 12
    for _ in range(num_types):
        slen, pos = read_7bit_int(res_bytes, pos)
        pos += slen
    if pos % 8:
        pos += 8 - (pos % 8)
    pos += 4 * num_res
    name_offsets = struct.unpack_from('<' + 'I' * num_res, res_bytes, pos)
    pos += 4 * num_res
    data_section_off, = struct.unpack_from('<I', res_bytes, pos)
    names_base = pos + 4
    entries = {}
    for idx in range(num_res):
        nlen, q = read_7bit_int(res_bytes, names_base + name_offsets[idx])
        name = res_bytes[q:q + nlen].decode('utf-16le')
        val_off, = struct.unpack_from('<I', res_bytes, q + nlen)
        vpos = data_section_off + val_off
        kind, vpos = read_7bit_int(res_bytes, vpos)
        if kind == 1:
            slen, vpos = read_7bit_int(res_bytes, vpos)
            val = res_bytes[vpos:vpos + slen].decode('utf-8')
            entries[name] = {'val': val, 'str_offset': vpos, 'str_len': slen}
        else:
            entries[name] = {'kind': kind, 'vpos': vpos}
    return entries


def decode_ihex(entries: dict, prefix: str) -> bytes:
    items = []
    for k, v in entries.items():
        if k.startswith(prefix) and k[len(prefix):].isdigit():
            items.append((int(k[len(prefix):]), v['val']))
    items.sort()
    mem = {}
    base = 0
    for _, line in items:
        s = line.strip()
        assert s.startswith(':'), f'Invalid Intel HEX prefix: {s[:20]}'
        rec = bytes.fromhex(s[1:])
        assert len(rec) >= 5 and len(rec) == 5 + rec[0] and (sum(rec) & 0xFF) == 0, f'Invalid Intel HEX record: {s[:20]}'
        addr = int.from_bytes(rec[1:3], 'big')
        kind = rec[3]
        payload = rec[4:-1]
        if kind == 0:
            for i, b in enumerate(payload):
                mem[base + addr + i] = b
        elif kind == 2:
            base = int.from_bytes(payload, 'big') << 4
        elif kind == 4:
            base = int.from_bytes(payload, 'big') << 16
    lo, hi = min(mem), max(mem)
    buf = bytearray(hi - lo + 1)
    for a, b in mem.items():
        buf[a - lo] = b
    return bytes(buf)


def calc_pe_checksum(data: bytes) -> int:
    pe_off, = struct.unpack_from('<I', data, 0x3C)
    csum_off = pe_off + 24 + 64
    total = 0
    n = len(data)
    padded = data + (b'\x00' if n % 2 else b'')
    for i in range(0, len(padded), 2):
        if i == csum_off or i == csum_off + 2:
            continue
        w, = struct.unpack_from('<H', padded, i)
        total += w
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def repack_and_verify_sfx(
    raw_prefix: bytes,
    old_zip: zipfile.ZipFile,
    new_res: bytes,
    output_exe: Path,
    expected_ver: str,
    expected_dev1: bytes,
    expected_dev2: bytes,
) -> tuple[bytes, bytes]:
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, 'w') as nz:
        for info in old_zip.infolist():
            data = new_res if info.filename == 'DeviceUpdater.resources' else old_zip.read(info.filename)
            zi = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            nz.writestr(zi, data, compress_type=info.compress_type)
    zip_bytes = zbuf.getvalue()

    sfx_mut = bytearray(raw_prefix)
    struct.pack_into('<Q', sfx_mut, ZIP_LEN_OFFSET, len(zip_bytes))
    pe_off, = struct.unpack_from('<I', sfx_mut, 0x3C)
    opt_magic, = struct.unpack_from('<H', sfx_mut, pe_off + 24)
    require(opt_magic in (0x10B, 0x20B), f'Unsupported PE magic: 0x{opt_magic:X}')
    dd_off = pe_off + 24 + (96 if opt_magic == 0x10B else 112)
    struct.pack_into('<II', sfx_mut, dd_off + 4 * 8, 0, 0)

    final_exe = bytearray(sfx_mut) + zip_bytes
    csum_off = pe_off + 24 + 64
    struct.pack_into('<I', final_exe, csum_off, calc_pe_checksum(final_exe))

    tmp_out = output_exe.with_name(f'.{output_exe.name}.{os.getpid()}.tmp')
    try:
        tmp_out.write_bytes(final_exe)
        rb = tmp_out.read_bytes()
        require(calc_pe_checksum(rb) == struct.unpack_from('<I', rb, csum_off)[0], 'PE CheckSum mismatch')
        require(struct.unpack_from('<II', rb, dd_off + 32) == (0, 0), 'Authenticode cert table not zeroed')
        rb_zip_len, = struct.unpack_from('<Q', rb, ZIP_LEN_OFFSET)
        require(rb_zip_len == len(zip_bytes), 'ZIP length mismatch')
        with zipfile.ZipFile(io.BytesIO(rb[ZIP_START_OFFSET:ZIP_START_OFFSET + rb_zip_len]), 'r') as rb_zip:
            require(rb_zip.testzip() is None, 'ZIP CRC check failed')
            rb_entries = parse_dotnet_resources(rb_zip.read('DeviceUpdater.resources'))
        require(rb_entries['DevFWVer2']['val'] == expected_ver, 'DevFWVer2 not updated')
        require(decode_ihex(rb_entries, 'Dev1FWLine') == expected_dev1, 'Dev1 altered!')
        rb_dev2 = decode_ihex(rb_entries, 'Dev2FWLine')
        require(rb_dev2 == expected_dev2, 'Dev2 altered!' if expected_ver == '2.99.00' else 'Dev2 patched image mismatch!')
        tmp_out.replace(output_exe)
        return rb, rb_dev2
    finally:
        if tmp_out.exists():
            tmp_out.unlink()


def build_v2_rollback(official_exe: Path, output_exe: Path, force: bool = False) -> dict:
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
    require(hashlib.sha256(off_dev2).hexdigest() == EXPECTED_DEV2_SHA256, 'Official Dev2 SHA-256 mismatch')

    dev2_ver = entries['DevFWVer2']
    require(dev2_ver['val'] == '2.01.01' and dev2_ver['str_len'] == 7, f"Unexpected DevFWVer2: {dev2_ver['val']}")
    res_mut = bytearray(res_bytes)
    so = dev2_ver['str_offset']
    res_mut[so:so + 7] = b'2.99.00'

    rb, _ = repack_and_verify_sfx(
        raw[:ZIP_START_OFFSET], old_zip, bytes(res_mut), output_exe, '2.99.00', off_dev1, off_dev2
    )

    return {
        'output_exe': str(output_exe),
        'size': len(rb),
        'sha256': hashlib.sha256(rb).hexdigest(),
        'dev1_sha256': hashlib.sha256(off_dev1).hexdigest(),
        'dev2_sha256': hashlib.sha256(off_dev2).hexdigest(),
        'gate_ver': '2.99.00',
        'stock_ver': '2.01.01',
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--official', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--force', action='store_true')
    args = ap.parse_args()
    res = build_v2_rollback(args.official, args.out, force=args.force)
    for k, v in res.items():
        print(f'{k}={v}')


if __name__ == '__main__':
    main()
