"""Viper V2 Pro v2.01.01: pinned, offline Dev2 raw-image threshold editor.

No updater output, device I/O, transport, or signature handling is provided.
All public operations fail closed on inputs other than the exact stock image.
"""
from __future__ import annotations

import hashlib
import io
from pathlib import Path
import re
import struct
import zipfile

EXE_SHA256 = '7960d9ea4ff60f59de92c632bd86a92aee5714c908bf75361323eb07f2467626'
EXE_SIZE = 4411328
HEX_SHA256 = 'a1eba799fd51302ed86d20229f4216618e4d7b62f1afaa1708459977f6098ff4'
RAW_SHA256 = '640ac07964f9698f64c81281608d8c90eddff3b38c48238bf7ece73ed67c8acf'
BASE, SIZE = 0x26000, 85980
MOVW = 0x2E240
DEFAULT, MIN_THRESHOLD, MAX_THRESHOLD = 7000, 1, 65535
TABLES = (0x2D710, 0x2D9CA, 0x2DC84, 0x2DF50)


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _word(data: bytes, pos: int) -> int:
    return struct.unpack_from('<H', data, pos)[0]


def _u32(data: bytes, pos: int) -> int:
    return struct.unpack_from('<I', data, pos)[0]


def _threshold(value: int) -> None:
    _require(type(value) is int and MIN_THRESHOLD <= value <= MAX_THRESHOLD,
             'threshold must be an integer in 1..65535; 0 removes the low branch')


def _stock(data: bytes) -> None:
    _require(type(data) is bytes and len(data) == SIZE, 'wrong stock image type/size')
    _require(_sha(data) == RAW_SHA256, 'wrong stock Dev2 SHA-256')


def _vint(data: bytes, pos: int) -> tuple[int, int]:
    val = 0
    for shift in range(0, 35, 7):
        _require(pos < len(data), 'truncated resource integer')
        b = data[pos]; pos += 1
        val |= (b & 127) << shift
        if b < 128:
            return val, pos
    raise ValueError('invalid resource integer')


def _extract(resource: bytes) -> bytes:
    """Read only the named Dev2 strings; validate the canonical HEX and image."""
    _require(_u32(resource, 0) == 0xBEEFCACE, 'wrong resource magic')
    p = 12 + _u32(resource, 8)
    version, count, types = struct.unpack_from('<III', resource, p); p += 12
    _require(version == 2 and count == 8639 and types <= 100, 'wrong resource table')
    for _ in range(types):
        n, p = _vint(resource, p); p += n
    p = (p + 7) & ~7
    offsets = struct.unpack_from('<' + 'I' * count, resource, p + 4 * count)
    p += 8 * count
    start = _u32(resource, p); names = p + 4
    _require(names <= start <= len(resource), 'bad resource bounds')
    lines = {}
    for offset in offsets:
        n, q = _vint(resource, names + offset)
        _require(q + n + 4 <= start, 'bad resource name bounds')
        name = resource[q:q+n].decode('utf-16le')
        match = re.fullmatch(r'Dev2FWLine(\d+)', name)
        if not match:
            continue
        index = int(match[1]); _require(index not in lines, 'duplicate HEX index')
        pos = start + _u32(resource, q + n)
        kind, pos = _vint(resource, pos); _require(kind == 1, 'HEX resource is not a string')
        size, pos = _vint(resource, pos)
        _require(pos + size <= len(resource), 'truncated HEX string')
        lines[index] = resource[pos:pos+size].decode('ascii').strip()
    _require(sorted(lines) == list(range(5378)), 'non-contiguous Dev2 HEX indices')
    ordered = [lines[i] for i in range(5378)]
    _require(_sha(('\n'.join(ordered) + '\n').encode('ascii')) == HEX_SHA256,
             'wrong Dev2 HEX text SHA-256')
    image, used = bytearray(SIZE), bytearray(SIZE)
    base = 0
    for i, line in enumerate(ordered):
        _require(re.fullmatch(r':[0-9A-Fa-f]+', line) is not None, 'invalid HEX syntax')
        r = bytes.fromhex(line[1:]); _require(len(r) >= 5 and r[0] + 5 == len(r) and sum(r) % 256 == 0, 'invalid HEX checksum/length')
        n, addr, kind, payload = r[0], int.from_bytes(r[1:3], 'big'), r[3], r[4:-1]
        if kind == 0:
            off = base + addr - BASE
            _require(0 <= off <= SIZE - n and not any(used[off:off+n]), 'overlap/out-of-range HEX')
            image[off:off+n] = payload; used[off:off+n] = b'\1' * n
        elif kind in (2, 4):
            _require(n == 2 and addr == 0, 'invalid HEX address')
            base = int.from_bytes(payload, 'big') << (4 if kind == 2 else 16)
        elif kind == 1:
            _require(n == 0 and addr == 0 and i == len(ordered)-1, 'invalid HEX EOF')
        elif kind in (3, 5):
            _require(n == 4 and addr == 0, 'invalid HEX entry')
        else:
            raise ValueError('unknown HEX record')
    _require(ordered[-1][7:9] == '01' and all(used), 'incomplete Dev2 image')
    raw = bytes(image); _stock(raw)
    return raw


def load(path: Path) -> bytes:
    """Load exact original updater as DATA, return the contiguous Dev2 raw image."""
    with Path(path).open('rb') as f:
        data = f.read(EXE_SIZE + 1)
    _require(len(data) == EXE_SIZE and _sha(data) == EXE_SHA256, 'wrong original updater size/SHA-256')
    pe = _u32(data, 0x3C); _require(data[pe:pe+4] == b'PE\0\0', 'invalid PE signature')
    opt = pe + 24; magic = _word(data, opt)
    _require(magic in (0x10B, 0x20B), 'invalid PE optional header')
    cert = _u32(data, opt + (96 if magic == 0x10B else 112) + 4 * 8)
    _require(0 < cert <= len(data), 'invalid PE certificate offset')
    with zipfile.ZipFile(io.BytesIO(data[:cert])) as z:
        _require(len(z.infolist()) == 13 and z.namelist().count('DeviceUpdater.resources') == 1,
                 'unexpected updater archive')
        info = z.getinfo('DeviceUpdater.resources')
        _require(info.file_size < 32 * 1024 * 1024, 'resource too large')
        return _extract(z.read(info))


def _decode_movw(data: bytes, address: int = MOVW) -> int:
    off = address - BASE
    h1, h2 = struct.unpack_from('<HH', data, off)
    _require(h1 & 0xFBF0 == 0xF240 and h2 & 0x8F00 == 0x0300,
             'expected Thumb MOVW r3')
    return ((h1 & 15) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 255)


def _encode_movw(data: bytes, value: int) -> bytes:
    off = MOVW - BASE
    _decode_movw(data)
    h1, h2 = struct.unpack_from('<HH', data, off)
    h1 = (h1 & ~0x040F) | (((value >> 11) & 1) << 10) | ((value >> 12) & 15)
    h2 = (h2 & ~0x70FF) | (((value >> 8) & 7) << 12) | (value & 255)
    return struct.pack('<HH', h1, h2)


def patch(stock: bytes, threshold: int) -> bytes:
    """Change only the immediate bits of the one MOVW; default is byte-identical."""
    _threshold(threshold); _stock(stock)
    _require(_decode_movw(stock) == DEFAULT, 'stock MOVW differs')
    off = MOVW - BASE
    candidate = stock[:off] + _encode_movw(stock, threshold) + stock[off+4:]
    verify(stock, candidate, threshold)
    return candidate


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits-1)) else value


def _bl_target(data: bytes, pc: int) -> int:
    h1, h2 = struct.unpack_from('<HH', data, pc - BASE)
    _require(h1 & 0xF800 == 0xF000 and h2 & 0xD000 == 0xD000, 'expected Thumb BL')
    s, j1, j2 = (h1 >> 10) & 1, (h2 >> 13) & 1, (h2 >> 11) & 1
    imm = (s << 24) | ((1 ^ j1 ^ s) << 23) | ((1 ^ j2 ^ s) << 22) | ((h1 & 1023) << 12) | ((h2 & 2047) << 1)
    return pc + 4 + _signed(imm, 25)


def _route(data: bytes, x: int, y: int, previous: int) -> int | None:
    """Interpret the actual Thumb CMP/branch/BL slice after the stock ingress gate.

    Returns the selected native table, or None when the previous table is retained.
    This is deliberately not a general CPU or sensor emulator.
    """
    regs = [x, y, previous, _decode_movw(data)]
    pc, carry, zero = 0x2E25C, False, False
    for _ in range(20):
        if pc == 0x2E29C:
            return None
        w = _word(data, pc - BASE)
        if w & 0xFFC0 == 0x4280:  # CMP register T1
            a, b = regs[w & 7], regs[(w >> 3) & 7]
            carry, zero = a >= b, a == b; pc += 2
        elif w & 0xF800 == 0x2800:  # CMP immediate T1
            a, b = regs[(w >> 8) & 7], w & 255
            carry, zero = a >= b, a == b; pc += 2
        elif w & 0xF000 == 0xD000:  # conditional B: EQ, NE, CS, CC
            cond = (w >> 8) & 15
            conditions = {0: zero, 1: not zero, 2: carry, 3: not carry}
            _require(cond in conditions, 'unexpected conditional branch')
            pc = pc + 4 + 2 * _signed(w & 255, 8) if conditions[cond] else pc + 2
        elif w & 0xF800 == 0xE000:  # unconditional B
            pc = pc + 4 + 2 * _signed(w & 2047, 11)
        elif w & 0xF800 == 0xF000:
            target = _bl_target(data, pc)
            _require(target in TABLES[:2], 'unexpected branch target in threshold path')
            return target
        else:
            raise ValueError(f'unexpected Thumb instruction at {pc:#x}: {w:04x}')
    raise ValueError('Thumb slice exceeded step limit')


def verify(stock: bytes, candidate: bytes, threshold: int) -> dict:
    """Validate identity, exact allowed bits and real branch behavior; raises on failure."""
    _threshold(threshold); _stock(stock)
    _require(type(candidate) is bytes and len(candidate) == SIZE, 'wrong candidate type/size')
    off = MOVW - BASE
    _require(candidate[:off] == stock[:off] and candidate[off+4:] == stock[off+4:],
             'candidate changed bytes outside the MOVW instruction')
    _require(candidate[off:off+4] == _encode_movw(stock, threshold), 'candidate changed opcode or wrong immediate')
    _require(_decode_movw(candidate) == threshold, 'candidate MOVW does not decode to threshold')
    _require(_decode_movw(stock) == DEFAULT, 'stock MOVW differs')
    # Pin the actual native call destinations as well as both otherwise untouched tables.
    for call, table in ((0x2E270, TABLES[0]), (0x2E266, TABLES[1])):
        _require(_bl_target(candidate, call) == table, 'native table call changed')
    for table in TABLES:
        _require(candidate[table-BASE:table-BASE+12] == stock[table-BASE:table-BASE+12], 'native table changed')
    points = sorted({v for v in (0, 1, threshold-1, threshold, threshold+1, 65534, 65535) if 0 <= v <= 65535})
    tests = 0
    for x in points:
        for y in points:
            for previous in (0, 1, 2, 3, 4, 255):
                high = x >= threshold or y >= threshold
                expected = (None if previous == 3 else TABLES[0]) if high else (None if previous == 4 else TABLES[1])
                _require(_route(candidate, x, y, previous) == expected, 'candidate Thumb branch behavior differs')
                tests += 1
    return dict(result='verified_offline', model='Viper V2 Pro', version='v2.01.01_r1',
                component='Dev2FWLine raw image', stock_sha256=RAW_SHA256,
                candidate_sha256=_sha(candidate), threshold=threshold, default=DEFAULT,
                allowed_address='0x2E240..0x2E243', allowed_offset='0x8240..0x8243',
                changed_bytes=sum(a != b for a, b in zip(stock, candidate)),
                native_tables=[hex(t) for t in TABLES], thumb_vectors=tests,
                scope='threshold ingress path only; sensor units, hardware and update acceptance not validated')
