"""Offline 00BE radio-component threshold editor. No device or updater execution."""
from __future__ import annotations

import hashlib
import io
import struct
import zipfile
from pathlib import Path

UPDATER_SHA256 = "9a29659c35510d86186570f3ccfff8e6320a71414cec37c99dcd6dbeba1a8717"
RADIO_SHA256 = "bbd18ebd210dd7aeef8839c77d169c399e106441988d41aadb9f403a08b246bf"
RADIO_BASE = 0x0E06C000
RADIO_SIZE = 201412
LOW_DEFAULT = 4000
HIGH_DEFAULT = 10000


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _need(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _resources(data: bytes) -> dict[str, bytes]:
    """Read just the two byte-array groups in a pinned .NET .resources file."""
    def u32(p: int) -> int:
        _need(0 <= p <= len(data) - 4, "resource integer out of bounds")
        return struct.unpack_from("<I", data, p)[0]

    def vint(p: int) -> tuple[int, int]:
        v = 0
        for i in range(5):
            _need(p < len(data), "resource integer truncated")
            q = data[p]
            p += 1
            v |= (q & 127) << (7 * i)
            if q < 128:
                return v, p
        raise ValueError("resource integer too long")

    _need(u32(0) == 0xBEEFCACE, "resource magic")
    p = 12 + u32(8)
    version, count, types = u32(p), u32(p + 4), u32(p + 8)
    _need(version == 2 and count == 1038 and types < 100, "resource header")
    p += 12
    for _ in range(types):
        n, p = vint(p)
        p += n
    p = (p + 7) & ~7
    offsets = [u32(p + 4 * count + 4 * i) for i in range(count)]
    p += 8 * count
    start_data, start_names = u32(p), p + 4
    _need(start_names <= start_data <= len(data), "resource regions")
    rows = []
    for off in offsets:
        n, p = vint(start_names + off)
        _need(p + n + 4 <= start_data, "resource name bounds")
        name = data[p:p + n].decode("utf-16le")
        pos = start_data + u32(p + n)
        _need(start_data <= pos < len(data), "resource value bounds")
        rows.append((pos, name))
    rows.sort()
    segments = {}
    for i, (pos, name) in enumerate(rows):
        if not name.startswith(("Suit1FWData", "Suit2FWData")):
            continue
        suffix = name[11:]
        _need(suffix.isascii() and suffix.isdigit(), "resource segment name")
        code, p = vint(pos)
        end = rows[i + 1][0] if i + 1 < count else len(data)
        n = u32(p)
        _need(code in (32, 33) and p + 4 + n == end, "resource byte array")
        key = (name[:11], int(suffix))
        _need(key not in segments, "duplicate resource segment")
        segments[key] = data[p + 4:end]
    result = {}
    for name, expected in (("Suit1FWData", 460), ("Suit2FWData", 525)):
        _need(all((name, i) in segments for i in range(expected)), "missing segment")
        _need(not any(k == name and i >= expected for k, i in segments), "extra segment")
        result[name] = b"".join(segments[name, i] for i in range(expected))
    return result


def _cbor(data: bytes):
    """Small definite-length CBOR reader for the pinned SUIT envelope only."""
    def item(p: int, depth: int):
        _need(depth < 30 and p < len(data), "CBOR bounds")
        q = data[p]
        p += 1
        major, n = q >> 5, q & 31
        if 24 <= n <= 27:
            k = 1 << (n - 24)
            _need(p + k <= len(data), "CBOR integer bounds")
            n = int.from_bytes(data[p:p + k], "big")
            p += k
        else:
            _need(n < 24, "indefinite CBOR not supported")
        if major == 0:
            return n, p
        if major == 1:
            return -1 - n, p
        if major in (2, 3):
            _need(p + n <= len(data), "CBOR string bounds")
            v = data[p:p + n]
            return (v if major == 2 else v.decode("utf-8")), p + n
        if major in (4, 5):
            _need(n <= 10000, "CBOR container bounds")
            out = []
            for _ in range(n * (1 if major == 4 else 2)):
                v, p = item(p, depth + 1)
                out.append(v)
            if major == 4:
                return tuple(out), p
            result = dict(zip(out[::2], out[1::2]))
            _need(len(result) == n, "duplicate CBOR key")
            return result, p
        if major == 6:
            v, p = item(p, depth + 1)
            return (n, v), p
        _need(major == 7 and n in (20, 21, 22), "CBOR type")
        return {20: False, 21: True, 22: None}[n], p

    result, end = item(0, 0)
    _need(end == len(data), "trailing CBOR")
    return result


def _radio_from_updater(raw: bytes) -> bytes:
    _need(_sha(raw) == UPDATER_SHA256, "not the pinned original updater")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        resources = z.read("DeviceUpdater.resources")
    suite = _resources(resources)["Suit2FWData"]
    _need(_sha(suite) == "06b9efc9acaedda275a968938b809d20cf9f09fdcd70940d5301dc35c6f8ea42",
          "00BE SUIT group mismatch")
    tag, envelope = _cbor(suite)
    _need(tag == 107, "SUIT tag")
    tag, radio_envelope = _cbor(envelope["#radio"])
    _need(tag == 107, "radio SUIT tag")
    return radio_envelope["#radio"]


def load(path: Path) -> bytes:
    """Read a pinned original updater or its extracted 00BE radio component."""
    raw = Path(path).read_bytes()
    stock = raw if len(raw) == RADIO_SIZE else _radio_from_updater(raw)
    _check_stock(stock)
    return stock


def _check_stock(stock: bytes) -> None:
    _need(type(stock) is bytes and len(stock) == RADIO_SIZE, "wrong radio size/type")
    _need(_sha(stock) == RADIO_SHA256, "not the pinned 00BE original radio")


# Only these complete 32-bit Thumb instructions may differ.  All other bytes
# (including the branch instructions and preset routines) remain identical.
_LOW_SITES = (
    (0x0E0847E6, 0), (0x0E0847EC, 1),
    (0x0E084842, 0), (0x0E08484A, 1),
    (0x0E08487A, 0), (0x0E084880, 1),
    (0x0E0848A0, 0), (0x0E0848A6, 1),
    (0x0E0848D6, 0), (0x0E0848DC, 1),
)
_HIGH_SITES = (
    0x0E0847D6, 0x0E084800, 0x0E084836,
    0x0E08486E, 0x0E084894,
)
_HIGH_MINUS_ONE_SITE = 0x0E08491C
_ALL_SITES = frozenset([a for a, _ in _LOW_SITES] + list(_HIGH_SITES)
                       + [_HIGH_MINUS_ONE_SITE])


def _expand(imm12: int) -> int:
    """ARM ThumbExpandImm for the legal immediate encodings."""
    b = imm12 & 255
    if imm12 >> 10 == 0:
        mode = (imm12 >> 8) & 3
        if mode:
            _need(b != 0, "unpredictable Thumb immediate")
        return (b, (b << 16) | b, (b << 24) | (b << 8),
                b * 0x01010101)[mode]
    value = 0x80 | (imm12 & 0x7F)
    rot = (imm12 >> 7) & 31
    return ((value >> rot) | (value << (32 - rot))) & 0xFFFFFFFF


def _encode_cmp(reg: int, value: int) -> bytes:
    _need(reg in (0, 1), "CMP register")
    # Search the actual Thumb modified-immediate domain; do not round.
    for imm in range(4096):
        if imm in (0x100, 0x200, 0x300):
            continue
        if _expand(imm) == value:
            h1 = 0xF1B0 | (((imm >> 11) & 1) << 10) | reg
            h2 = 0x0F00 | (((imm >> 8) & 7) << 12) | (imm & 255)
            return struct.pack("<HH", h1, h2)
    raise ValueError("low threshold is not representable by Thumb CMP.W immediate")


def _decode_cmp(raw: bytes) -> tuple[int, int]:
    h1, h2 = struct.unpack("<HH", raw)
    _need((h1 & 0xFBF0) == 0xF1B0 and (h2 & 0x8F00) == 0x0F00,
          "not CMP.W immediate")
    reg = h1 & 15
    _need(reg in (0, 1), "wrong CMP register")
    imm = (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 255)
    return reg, _expand(imm)


def _encode_movw(value: int) -> bytes:
    _need(0 <= value <= 0xFFFF, "MOVW immediate out of range")
    h1 = 0xF240 | (((value >> 11) & 1) << 10) | ((value >> 12) & 15)
    h2 = (((value >> 8) & 7) << 12) | 0x0300 | (value & 255)
    return struct.pack("<HH", h1, h2)


def _decode_movw(raw: bytes) -> int:
    h1, h2 = struct.unpack("<HH", raw)
    _need((h1 & 0xFBF0) == 0xF240 and (h2 & 0x8F00) == 0x0300,
          "not MOVW r3 immediate")
    return ((h1 & 15) << 12) | (((h1 >> 10) & 1) << 11) | \
        (((h2 >> 12) & 7) << 8) | (h2 & 255)


def _thresholds(threshold: int, high: int) -> None:
    _need(type(threshold) is int and type(high) is int, "thresholds must be integers")
    _need(1 <= threshold < high <= 0xFFFF, "require 1 <= low < high <= 65535")
    _encode_cmp(0, threshold)  # fail closed if not exactly encodable


def _at(data: bytes, address: int, size: int = 4) -> bytes:
    off = address - RADIO_BASE
    _need(0 <= off <= len(data) - size, "address out of radio")
    return data[off:off + size]


def _validate_sites(data: bytes, low: int, high: int) -> None:
    for address, reg in _LOW_SITES:
        _need(_decode_cmp(_at(data, address)) == (reg, low),
              f"incorrect CMP.W at {address:#x}")
    for address in _HIGH_SITES:
        _need(_decode_movw(_at(data, address)) == high,
              f"incorrect MOVW at {address:#x}")
    _need(_decode_movw(_at(data, _HIGH_MINUS_ONE_SITE)) == high - 1,
          "incorrect high-minus-one MOVW")


def patch(stock: bytes, threshold: int, high: int = HIGH_DEFAULT) -> bytes:
    """Return a modified raw radio image; never writes files or device state."""
    _check_stock(stock)
    _thresholds(threshold, high)
    _validate_sites(stock, LOW_DEFAULT, HIGH_DEFAULT)
    if (threshold, high) == (LOW_DEFAULT, HIGH_DEFAULT):
        return stock
    out = bytearray(stock)
    replacements = [(a, _encode_cmp(r, threshold)) for a, r in _LOW_SITES]
    replacements += [(a, _encode_movw(high)) for a in _HIGH_SITES]
    replacements.append((_HIGH_MINUS_ONE_SITE, _encode_movw(high - 1)))
    for address, instruction in replacements:
        off = address - RADIO_BASE
        out[off:off + 4] = instruction
    result = bytes(out)
    _validate_sites(result, threshold, high)
    return result


# The probe executes only the small, audited Thumb dispatch subset.  Preset
# calls are a boundary: it does not run a preset, radio, or sensor routine.
_PRESETS = {
    0x0E083040: 0, 0x0E0834B0: 1, 0x0E080874: 2,
    0x0E080CE0: 3, 0x0E08114C: 4, 0x0E0815B8: 5,
    0x0E081A24: 6, 0x0E081E90: 7, 0x0E0822FC: 8,
    0x0E082768: 9, 0x0E082BD4: 10, 0x0E083920: 11,
    0x0E083D84: 12, 0x0E0841E8: 13,
}


def _signed(value: int, bits: int) -> int:
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def _probe(data: bytes, start: int, x: int, y: int, cached: int) -> tuple[int, bool]:
    """Interpret real dispatch bytes; return (selected preset, called)."""
    r = [x, y, cached, 0, 0, 0, 0, 0]
    pc = start
    c = z = False

    def compare(a: int, b: int) -> None:
        nonlocal c, z
        c, z = a >= b, a == b

    def condition(cond: int) -> bool:
        choices = {0: z, 1: not z, 2: c, 3: not c,
                   8: c and not z, 9: not c or z}
        _need(cond in choices, f"unsupported Thumb condition {cond}")
        return choices[cond]

    for _ in range(80):
        h = struct.unpack("<H", _at(data, pc, 2))[0]
        if (h & 0xF800) == 0x4800:  # LDR literal: only the cached-mode pointer
            r[(h >> 8) & 7] = 0xDEAD0000
            pc += 2
        elif h == 0x7822:  # LDRB r2, [r4]; mocked cached-mode byte
            r[2] = cached
            pc += 2
        elif (h & 0xF800) == 0x2800:  # CMP immediate
            compare(r[(h >> 8) & 7], h & 255)
            pc += 2
        elif (h & 0xFFC0) == 0x4280:  # CMP register
            compare(r[h & 7], r[(h >> 3) & 7])
            pc += 2
        elif (h & 0xF000) == 0xD000:  # B<cond> T1
            pc = pc + 4 + _signed((h & 255) << 1, 9) if condition((h >> 8) & 15) else pc + 2
        elif h == 0xBD38:  # POP ending the dispatch without a preset call
            return cached, False
        elif (h & 0xF800) in (0xE800, 0xF000, 0xF800):
            h2 = struct.unpack("<H", _at(data, pc + 2, 2))[0]
            raw = _at(data, pc)
            if (h & 0xFBF0) == 0xF240:  # MOVW r3
                r[3] = _decode_movw(raw)
                pc += 4
            elif (h & 0xFBF0) == 0xF1B0:  # CMP.W r0/r1
                reg, imm = _decode_cmp(raw)
                compare(r[reg], imm)
                pc += 4
            elif (h & 0xF800) == 0xF000 and (h2 & 0xD000) == 0x8000:
                # B<cond>.W T3: S:J2:J1:imm6:imm11:0
                disp = (((h >> 10) & 1) << 20) | (((h2 >> 11) & 1) << 19) | \
                    (((h2 >> 13) & 1) << 18) | ((h & 63) << 12) | ((h2 & 2047) << 1)
                pc = pc + 4 + _signed(disp, 21) if condition((h >> 6) & 15) else pc + 4
            elif (h & 0xF800) == 0xF000 and (h2 & 0xD000) == 0xD000:
                # BL T1; resolve the actual destination, not a call-site label.
                s = (h >> 10) & 1
                i1, i2 = 1 ^ ((h2 >> 13) & 1) ^ s, 1 ^ ((h2 >> 11) & 1) ^ s
                disp = (s << 24) | (i1 << 23) | (i2 << 22) | ((h & 1023) << 12) | ((h2 & 2047) << 1)
                target = pc + 4 + _signed(disp, 25)
                _need(target in _PRESETS, f"unexpected preset call {target:#x}")
                return _PRESETS[target], True
            else:
                raise ValueError(f"unsupported Thumb instruction at {pc:#x}: {raw.hex()}")
        else:
            raise ValueError(f"unsupported Thumb instruction at {pc:#x}: {h:04x}")
    raise ValueError("Thumb dispatch did not terminate")


def _behavior(data: bytes, low: int, high: int) -> int:
    # Each route starts after its stock mode-family preconditions. The special
    # high-minus-one route uses >= high, unlike the ordinary > high routes.
    routes = (
        (0x0E0847D6, 11, 12, 13, False),
        (0x0E084800, 11, 12, 13, False),
        (0x0E084836, 2, 3, 4, False),
        (0x0E08486E, 5, 6, 7, False),
        (0x0E084894, 8, 9, 10, False),
        (0x0E0848D6, 0, 1, 1, False),
        (0x0E08491C, 2, 3, 4, True),
    )
    points = sorted({v for v in (0, low - 1, low, low + 1, high - 1,
                                 high, high + 1, 65535) if 0 <= v <= 65535})
    count = 0
    for start, base_mode, mid_mode, high_mode, inclusive in routes:
        for x in points:
            for y in points:
                xy = max(x, y)
                expected = (high_mode if start != 0x0E0848D6 and
                            (xy >= high if inclusive else xy > high) else
                            mid_mode if xy > low else base_mode)
                for cached in (255, expected):
                    actual, called = _probe(data, start, x, y, cached)
                    _need(actual == expected and called == (cached != expected),
                          f"dispatch mismatch at {start:#x}: x={x} y={y} cached={cached}")
                    count += 1
    return count


def verify(stock: bytes, candidate: bytes, threshold: int,
           high: int = HIGH_DEFAULT) -> dict:
    """Validate exact allowlist, decoded instructions and actual Thumb branches.

    Invalid input is reported as JSON-serializable {'ok': False, 'errors': ...}.
    The model stops at stock preset calls; it is not a hardware test.
    """
    try:
        _check_stock(stock)
        _thresholds(threshold, high)
        _need(type(candidate) is bytes and len(candidate) == len(stock),
              "wrong candidate size/type")
        _validate_sites(stock, LOW_DEFAULT, HIGH_DEFAULT)
        _validate_sites(candidate, threshold, high)
        restored = bytearray(candidate)
        changed = []
        for address in sorted(_ALL_SITES):
            off = address - RADIO_BASE
            old, new = stock[off:off + 4], candidate[off:off + 4]
            if old != new:
                changed.append({"address": f"0x{address:08X}", "offset": off,
                                "before": old.hex(), "after": new.hex()})
            restored[off:off + 4] = old
        _need(bytes(restored) == stock, "candidate changed bytes outside allowlist")
        probes = _behavior(candidate, threshold, high)
        return {"ok": True, "low": threshold, "high": high,
                "stock_sha256": _sha(stock), "candidate_sha256": _sha(candidate),
                "changed_instructions": changed, "thumb_probe_cases": probes,
                "scope": "00BE raw radio; no package, signature or device validation"}
    except (ValueError, struct.error) as exc:
        return {"ok": False, "errors": [str(exc)]}
