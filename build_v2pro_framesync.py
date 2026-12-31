"""Offline lossless Frame Sync + 0B:86 builder for Razer Viper V2 Pro (00A6/00A5, v2.01.01_r1).

Compiles framesync_v2pro.c with ARM GCC 14.2.1 (-Wall -Wextra -Werror), performs 100% lossless
compression of the PAW3950 Init table + M0..M3 mode tables + 7 verified duplicate/loop blocks,
installs the full hardware Frame Sync engine (GPIOTE P1.00 + PPI CH8 + TIMER4 CC1/CC2) and
unified 0B:86 persistent livehook, and preserves exact Dev2 image length (85,980 B).

Strictly offline: never runs any vendor updater and never touches hardware.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import io
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path
from output_guard import create_owned_temp, cleanup_owned_temp, publish_verified_outputs

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP

HERE = Path(__file__).resolve().parent

BASE = 0x00026000
SIZE = 85980
SP_INIT = 0x20007B58

STOCK_SPI_READ = 0x0003935C
STOCK_SPI_WRITE = 0x000393C4
STOCK_DELAY_MS = 0x000347F0
STOCK_0B_HANDLER = 0x00037058
STOCK_BURST_THUNK = 0x00039024
STOCK_MOTION_BURST_POLL = 0x00039288
COMMON_MODE_TAIL = 0x0002E220

HOOK_0B_CALL_SITE = 0x00036D30
HOOK_BURST_CALL_SITE = 0x00034DBC

INIT_START = 0x0002C858
INIT_END = 0x0002CE4C
TBL_BLOB_VA = 0x0002C864

MODE_TABLES = [
    (0x0002D710, 0x0002D9CA),  # M0
    (0x0002D9CA, 0x0002DC84),  # M1
    (0x0002DC84, 0x0002DF50),  # M2
    (0x0002DF50, 0x0002E218),  # M3
]

MODE_STUB_VAS = [0x0002D710, 0x0002D718, 0x0002D720, 0x0002D728]

# All 5 external BL sites calling M0..M3 (Ghidra & binary verified)
MODE_CALLERS = [
    (0x0002E266, 1, 0x0002D9CA),
    (0x0002E270, 0, 0x0002D710),
    (0x0002E296, 3, 0x0002DF50),
    (0x0002E2A4, 2, 0x0002DC84),
    (0x00038FD6, 2, 0x0002DC84),
]

ELF_SLOTS = {
    ".text.main": (0x0002D730, 2816),
    ".text.init": (0x0002CB8C, 704),
    ".text.vec":  (0x00026100, 256),
    ".text.d1":   (0x0003750C, 158),
    ".text.d2":   (0x00034228, 156),
    ".text.d3":   (0x00039768, 56),
    ".text.d4":   (0x00039878, 46),
    ".text.d5":   (0x000396C4, 24),
    ".text.d6":   (0x0003419C, 24),
    ".text.d7":   (0x00039800, 58),
}

OFFICIAL_FILENAME = "ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe"
ZIP_START_OFFSET = 0x0001FA3D
ZIP_LEN_OFFSET = 0x0001FA35
UPGRADE_GATE_VER = "2.99.00"
ROLLBACK_GATE_VER = "9.99.99"
STOCK_VER = "2.01.01"
INTERNAL_VER_VA = 0x0003A7E6       # copied to RAM 0x2002EC16 on boot; read by 00:81 & 00:87
INTERNAL_VER_STOCK = bytes([2, 1, 1])
INTERNAL_VER_PATCHED = bytes([2, 99, 0])  # v2.99.00 matches UPGRADE_GATE_VER
TXPOWER_PATCH_VAS = (0x000314C4, 0x00039DD8)  # movs r1, #4 (04 21) -> #8 (08 21) for +8 dBm RADIO->TXPOWER


def encode_bl(src: int, dst: int) -> bytes:
    off = dst - (src + 4)
    assert -(1 << 24) <= off < (1 << 24) and (off & 1) == 0
    s = (off >> 24) & 1
    i1 = (off >> 23) & 1
    i2 = (off >> 22) & 1
    j1 = (1 ^ i1) ^ s
    j2 = (1 ^ i2) ^ s
    imm10 = (off >> 12) & 0x3FF
    imm11 = (off >> 1) & 0x7FF
    return struct.pack("<HH", 0xF000 | (s << 10) | imm10, 0xD000 | (j1 << 13) | (j2 << 11) | imm11)


def encode_bw(src: int, dst: int) -> bytes:
    off = dst - (src + 4)
    assert -(1 << 24) <= off < (1 << 24) and (off & 1) == 0
    s = (off >> 24) & 1
    i1 = (off >> 23) & 1
    i2 = (off >> 22) & 1
    j1 = (1 ^ i1) ^ s
    j2 = (1 ^ i2) ^ s
    imm10 = (off >> 12) & 0x3FF
    imm11 = (off >> 1) & 0x7FF
    return struct.pack("<HH", 0xF000 | (s << 10) | imm10, 0x9000 | (j1 << 13) | (j2 << 11) | imm11)


def encode_b16(src: int, dst: int) -> bytes:
    off = (dst - (src + 4)) // 2
    assert -1024 <= off <= 1023, f"b16 out of range: {src:#x} -> {dst:#x}"
    return struct.pack("<H", 0xE000 | (off & 0x7FF))


def encode_beq16(src: int, dst: int) -> bytes:
    off = (dst - (src + 4)) // 2
    assert -128 <= off <= 127, f"beq16 out of range: {src:#x} -> {dst:#x}"
    return struct.pack("<H", 0xD000 | (off & 0xFF))


def encode_cbz(src: int, rn: int, dst: int) -> bytes:
    off = dst - (src + 4)
    assert 0 <= off <= 126 and (off & 1) == 0, f"cbz out of range: {src:#x} -> {dst:#x}"
    i = (off >> 6) & 1
    imm5 = (off >> 1) & 0x1F
    return struct.pack("<H", 0xB100 | (i << 9) | (imm5 << 3) | (rn & 7))


def encode_adr16(src: int, rd: int, dst: int) -> bytes:
    pc = (src + 4) & ~3
    diff = dst - pc
    assert 0 <= diff <= 1020 and (diff & 3) == 0, f"adr16 out of range: {src:#x} -> {dst:#x}"
    return struct.pack("<H", 0xA000 | ((rd & 7) << 8) | (diff >> 2))


def encode_adrw_sub(src: int, rd: int, dst: int) -> bytes:
    pc = (src + 4) & ~3
    imm = pc - dst
    assert 0 <= imm <= 4095, f"adrw_sub out of range: {src:#x} -> {dst:#x} (imm={imm})"
    i = (imm >> 11) & 1
    imm3 = (imm >> 8) & 7
    imm8 = imm & 0xFF
    return struct.pack("<HH", 0xF2AF | (i << 10), (imm3 << 12) | ((rd & 0xF) << 8) | imm8)


def encode_movw(rd: int, imm16: int) -> bytes:
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 7
    imm8 = imm16 & 0xFF
    return struct.pack("<HH", 0xF240 | (i << 10) | imm4, (imm3 << 12) | ((rd & 0xF) << 8) | imm8)


def encode_movt(rd: int, imm16: int) -> bytes:
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 7
    imm8 = imm16 & 0xFF
    return struct.pack("<HH", 0xF2C0 | (i << 10) | imm4, (imm3 << 12) | ((rd & 0xF) << 8) | imm8)


def parse_dotnet_resources(data: bytes) -> dict[str, dict]:
    magic, = struct.unpack_from("<I", data, 0)
    assert magic == 0xBEEFCACE
    hdr_ver, hdr_size = struct.unpack_from("<II", data, 4)
    pos = 12 + hdr_size
    res_ver, num_res, num_types = struct.unpack_from("<III", data, pos)
    pos += 12
    for _ in range(num_types):
        n = 0; shift = 0
        while True:
            b = data[pos]; pos += 1
            n |= (b & 0x7F) << shift
            if not (b & 0x80): break
            shift += 7
        pos += n
    pos = (pos + 7) & ~7
    pos += 4 * num_res
    name_offs = struct.unpack_from(f"<{num_res}I", data, pos)
    pos += 4 * num_res
    data_sec = struct.unpack_from("<I", data, pos)[0]
    name_sec = pos + 4
    entries = {}
    for noff in name_offs:
        p = name_sec + noff
        n = 0; shift = 0
        while True:
            b = data[p]; p += 1
            n |= (b & 0x7F) << shift
            if not (b & 0x80): break
            shift += 7
        name = data[p : p + n].decode("utf-16le")
        doff = struct.unpack_from("<I", data, p + n)[0]
        dp = data_sec + doff
        tcode = 0; shift = 0
        while True:
            b = data[dp]; dp += 1
            tcode |= (b & 0x7F) << shift
            if not (b & 0x80): break
            shift += 7
        if tcode == 1:
            slen = 0; shift = 0
            while True:
                b = data[dp]; dp += 1
                slen |= (b & 0x7F) << shift
                if not (b & 0x80): break
                shift += 7
            val = data[dp : dp + slen].decode("utf-8")
            entries[name] = {"val": val, "str_offset": dp, "str_len": slen}
    return entries


def decode_ihex(entries: dict[str, dict], prefix: str) -> bytes:
    items = sorted((int(k[len(prefix):]), entries[k]["val"]) for k in entries if k.startswith(prefix) and k[len(prefix):].isdigit())
    chunks = {}
    cur = 0
    for _, line in items:
        s = line.strip()
        assert s.startswith(":"), f"Invalid Intel HEX prefix: {s[:20]}"
        rec = bytes.fromhex(s[1:])
        assert len(rec) >= 5 and len(rec) == 5 + rec[0] and (sum(rec) & 0xFF) == 0, f"Invalid Intel HEX record: {s[:20]}"
        n, addr, kind, payload = rec[0], int.from_bytes(rec[1:3], "big"), rec[3], rec[4:-1]
        if kind == 2: cur = int.from_bytes(payload, "big") << 4
        elif kind == 4: cur = int.from_bytes(payload, "big") << 16
        elif kind == 0: chunks[cur + addr] = payload
    lo = min(chunks)
    hi = max(a + len(p) for a, p in chunks.items())
    out = bytearray(hi - lo)
    for a, p in chunks.items():
        out[a - lo : a - lo + len(p)] = p
    return bytes(out)


def load_stock_dev2(official_exe: Path) -> bytes:
    raw = official_exe.read_bytes()
    if not (hashlib.sha256(raw).hexdigest().lower() == "7960d9ea4ff60f59de92c632bd86a92aee5714c908bf75361323eb07f2467626"):
        raise RuntimeError("Official V2Pro EXE SHA-256 mismatch")
    zlen, = struct.unpack_from("<Q", raw, ZIP_LEN_OFFSET)
    zf = zipfile.ZipFile(io.BytesIO(raw[ZIP_START_OFFSET : ZIP_START_OFFSET + zlen]), "r")
    ents = parse_dotnet_resources(zf.read("DeviceUpdater.resources"))
    dev2 = decode_ihex(ents, "Dev2FWLine")
    assert len(dev2) == SIZE, f"Unexpected Dev2 size: {len(dev2):#x}"
    if not (hashlib.sha256(dev2).hexdigest().lower() == "640ac07964f9698f64c81281608d8c90eddff3b38c48238bf7ece73ed67c8acf"):
        raise RuntimeError("Official V2Pro Dev2 SHA-256 mismatch")
    return dev2


def _trace_stock_init(stock_img: bytes) -> list[tuple[str, int, int]]:
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x00020000, 0x20000)
    uc.mem_map(0x20000000, 0x40000)
    uc.mem_write(BASE, stock_img)
    uc.reg_write(UC_ARM_REG_SP, SP_INIT)
    stop = 0x2000FF00
    uc.reg_write(UC_ARM_REG_LR, stop | 1)
    ops: list[tuple[str, int, int]] = []

    def hk(u, addr, _sz, _):
        if addr == stop:
            u.emu_stop()
            return
        if addr == STOCK_SPI_WRITE:
            ops.append(("W", u.reg_read(UC_ARM_REG_R0) & 0xFF, u.reg_read(UC_ARM_REG_R1) & 0xFF))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return
        if addr == STOCK_DELAY_MS:
            ops.append(("D", u.reg_read(UC_ARM_REG_R0) & 0xFF, 0))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return

    uc.hook_add(UC_HOOK_CODE, hk)
    uc.emu_start(INIT_START | 1, stop, count=50000)
    assert len(ops) == 190
    return ops


def _trace_stock_mode(stock_img: bytes, mode_idx: int, rd40_val: int = 0) -> list[tuple[str, int, int]]:
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(0x00020000, 0x20000)
    uc.mem_map(0x20000000, 0x40000)
    uc.mem_write(BASE, stock_img)
    uc.reg_write(UC_ARM_REG_SP, SP_INIT)
    stop = 0x2000FF00
    uc.reg_write(UC_ARM_REG_LR, stop | 1)
    ops: list[tuple[str, int, int]] = []

    def hk(u, addr, _sz, _):
        if addr in (stop, COMMON_MODE_TAIL):
            u.emu_stop()
            return
        if addr == STOCK_SPI_WRITE:
            ops.append(("W", u.reg_read(UC_ARM_REG_R0) & 0xFF, u.reg_read(UC_ARM_REG_R1) & 0xFF))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return
        if addr == STOCK_SPI_READ:
            reg = u.reg_read(UC_ARM_REG_R0) & 0xFF
            ops.append(("RD", reg, 0))
            u.reg_write(UC_ARM_REG_R0, rd40_val)
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return

    uc.hook_add(UC_HOOK_CODE, hk)
    uc.emu_start(MODE_TABLES[mode_idx][0] | 1, stop, count=50000)
    return ops


def build_lossless_blob(stock_img: bytes) -> tuple[bytes, dict[str, int]]:
    def encode_tokens(ops: list[tuple[str, int, int]]) -> list[bytes]:
        toks = []
        for k, a, b in ops:
            if k == "W":
                toks.append(bytes([0x80 | b]) if (a == 0x7F and b < 0x20) else bytes([a, b]))
            elif k == "D":
                toks.append(bytes([0xFD, a]))
            elif k == "RD40":
                toks.append(bytes([0xFC]))
            elif k == "RMW40":
                toks.append(bytes([0xFE, a]))
        return toks

    streams: dict[str, list[bytes]] = {"INIT": encode_tokens(_trace_stock_init(stock_img))}
    for i in range(4):
        raw0 = _trace_stock_mode(stock_img, i, rd40_val=0x00)
        rawf = _trace_stock_mode(stock_img, i, rd40_val=0xFF)
        assert len(raw0) == len(rawf)
        ops = []
        for (k0, a0, b0), (_, _, bf) in zip(raw0, rawf):
            if k0 == "RD" and a0 == 0x40:
                ops.append(("RD40", 0, 0))
            elif k0 == "W" and a0 == 0x40 and b0 != bf:
                ops.append(("RMW40", b0 & 0x03, 0))
            else:
                assert b0 == bf
                ops.append((k0, a0, b0))
        streams[f"M{i}"] = encode_tokens(ops)

    streams["D1"] = encode_tokens([
        ("W", 0x7F, 5), ("W", 0x44, 0x45), ("W", 0x7F, 0x0D), ("W", 0x48, 0xCC),
        ("W", 0x7F, 5), ("W", 0x46, 0xFB), ("W", 0x7F, 0), ("W", 0x54, 0),
        ("W", 0x7F, 6), ("W", 0x71, 0x95), ("W", 0x7F, 0),
    ])

    blob = bytearray()
    pure: list[bool] = []
    offsets: dict[str, int] = {}
    for name in ("INIT", "M0", "M2", "M1", "M3", "D1"):
        toks = streams[name]
        raw_seq = b"".join(toks)
        bounds = set()
        pos_b = 0
        for t in toks:
            bounds.add(pos_b)
            pos_b += len(t)
        bounds.add(pos_b)
        offsets[name] = len(blob)
        i = 0
        while i < len(raw_seq):
            best_len = 0
            best_off = 0
            max_b = min(255, len(raw_seq) - i)
            if max_b >= 6:
                for pos in range(0, len(blob) - 5):
                    if not pure[pos]:
                        continue
                    l = 0
                    while l < max_b and pos + l < len(blob) and pure[pos + l] and blob[pos + l] == raw_seq[i + l]:
                        l += 1
                    while l >= 6 and (i + l) not in bounds:
                        l -= 1
                    if l >= 6 and l > best_len:
                        best_len = l
                        best_off = pos
            if best_len >= 6:
                blob.extend([0xFB, best_off & 0xFF, (best_off >> 8) & 0xFF, best_len])
                pure.extend([False] * 4)
                i += best_len
            else:
                tlen = 1 if ((0x80 <= raw_seq[i] < 0xA0) or raw_seq[i] == 0xFC) else 2
                blob.extend(raw_seq[i : i + tlen])
                pure.extend([True] * tlen)
                i += tlen
        blob.append(0xFF)
        pure.append(False)

    assert TBL_BLOB_VA + len(blob) <= ELF_SLOTS[".text.init"][0], (
        f"Blob overflow: {TBL_BLOB_VA + len(blob):#x} > {ELF_SLOTS['.text.init'][0]:#x}"
    )
    return bytes(blob), offsets


def _find_arm_tool(name: str = "arm-none-eabi-gcc") -> str:
    if name == "arm-none-eabi-gcc":
        env_gcc = os.environ.get("ARM_NONE_EABI_GCC")
        if env_gcc and Path(env_gcc).is_file():
            return env_gcc
    env_dir = os.environ.get("ARM_GCC_DIR")
    if env_dir:
        base = Path(env_dir)
        for cand in (base / name, base / f"{name}.exe", base / "bin" / name, base / "bin" / f"{name}.exe"):
            if cand.is_file():
                return str(cand)
    hit = shutil.which(name)
    if hit:
        return hit
    if os.name == "nt":
        roots = [
            Path(p)
            for p in (
                os.environ.get("ProgramFiles(x86)"),
                os.environ.get("ProgramFiles"),
                os.environ.get("SystemDrive", "C:") + "/Tools",
            )
            if p
        ]
        for root in roots:
            if not root.is_dir():
                continue
            for pat in (
                f"Arm GNU Toolchain arm-none-eabi/*/bin/{name}.exe",
                f"xpack-arm-none-eabi-gcc*/bin/{name}.exe",
            ):
                for cand in sorted(root.glob(pat), reverse=True):
                    if cand.is_file():
                        return str(cand)
    raise FileNotFoundError(
        f"Tool not found: {name}. Install Arm GNU Toolchain on PATH or set ARM_GCC_DIR / ARM_NONE_EABI_GCC."
    )


def compile_framesync_elf() -> tuple[dict[str, bytes], dict[str, int], bytes]:
    gcc = _find_arm_tool("arm-none-eabi-gcc")

    with tempfile.TemporaryDirectory() as tmp:
        elf_path = Path(tmp) / "framesync_v2pro.elf"
        cmd = [
            gcc, "-mcpu=cortex-m4", "-mthumb", "-Oz", "-fomit-frame-pointer",
            "-ffreestanding", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
            "-T", str(HERE / "framesync_v2pro.ld"), "-nostdlib",
            "-Wl,--gc-sections,-z,max-page-size=4096",
            str(HERE / "framesync_v2pro.c"), "-o", str(elf_path),
        ]
        subprocess.run(cmd, check=True)
        raw = elf_path.read_bytes()

    assert raw[:4] == b"\x7fELF" and raw[4] == 1 and raw[5] == 1
    e_shoff, = struct.unpack_from("<I", raw, 32)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 46)
    shdrs = [struct.unpack_from("<10I", raw, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]

    def get_str(tbl: int, idx: int) -> str:
        end = raw.index(b"\x00", tbl + idx)
        return raw[tbl + idx : end].decode("ascii")

    sections: dict[str, bytes] = {}
    symbols: dict[str, int] = {}
    symtab_idx = strtab_idx = None
    for idx, sh in enumerate(shdrs):
        nm = get_str(shstr_off, sh[0])
        sh_type, sh_flags, sh_addr, sh_offset, sh_size = sh[1], sh[2], sh[3], sh[4], sh[5]
        if nm in ELF_SLOTS:
            exp_va, max_len = ELF_SLOTS[nm]
            assert sh_addr == exp_va, f"{nm} addr {sh_addr:#x} != {exp_va:#x}"
            assert 0 < sh_size <= max_len, f"{nm} size {sh_size} > {max_len}"
            sections[nm] = raw[sh_offset : sh_offset + sh_size]
        elif (sh_flags & 0x2) and sh_size > 0:
            raise AssertionError(f"Unexpected SHF_ALLOC section: {nm} ({sh_size} B)")
        elif sh_type == 2:
            symtab_idx, strtab_idx = idx, sh[6]

    assert len(sections) == len(ELF_SLOTS)
    assert symtab_idx is not None and strtab_idx is not None
    sym_off, sym_sz = shdrs[symtab_idx][4], shdrs[symtab_idx][5]
    str_off = shdrs[strtab_idx][4]
    for pos in range(sym_off, sym_off + sym_sz, 16):
        st_name, st_val, _, _, _, _ = struct.unpack_from("<IIIBBH", raw, pos)
        if st_name:
            symbols[get_str(str_off, st_name)] = st_val
    return sections, symbols, raw


def _build_loop_d1(tbl_d1_va: int, table_exec_va: int) -> bytes:
    """0x000374E6..0x00037508 (34 B): shared 11-write SPI block + pop + SPI_WRITE(0x40, 0x83/0x80)."""
    base = 0x000374E6
    code = bytearray()
    code += struct.pack("<H", 0x2083)                      # 374E6: movs r0, #0x83
    code += encode_b16(base + len(code), 0x000374EC)       # 374E8: b 374EC
    code += struct.pack("<H", 0x2080)                      # 374EA: movs r0, #0x80  (beq target!)
    code += struct.pack("<H", 0xB403)                      # 374EC: push {r0, r1}
    code += encode_movw(0, tbl_d1_va & 0xFFFF)             # 374EE: movw r0, lo
    code += encode_movt(0, (tbl_d1_va >> 16) & 0xFFFF)     # 374F2: movt r0, hi
    code += encode_bl(base + len(code), table_exec_va)     # 374F6: bl v2pro_table_exec
    code += struct.pack("<H", 0xBC06)                      # 374FA: pop {r1, r2}
    code += struct.pack("<HH", 0xE8BD, 0x43F8)             # 374FC: pop.w {r3..r8, sb, lr}
    code += struct.pack("<H", 0x2040)                      # 37500: movs r0, #0x40
    code += encode_b16(base + len(code), 0x00037506)       # 37502: b 37506 (skip stock 0x37504 trampoline!)
    code += encode_b16(base + len(code), 0x00037632)       # 37504: b 37632 (PRESERVED stock 0xFE:0xB8 trampoline!)
    code += encode_bw(base + len(code), STOCK_SPI_WRITE)   # 37506: b.w SPI_WRITE
    code += struct.pack("<H", 0xBF00)                      # 3750A: nop (4-byte align SLOT_D1 @ 0x3750C)
    if not (len(code) == 38 and base + len(code) == 0x0003750C):
        raise RuntimeError(f"Unexpected D1 stub size: {len(code)}")
    return bytes(code)


def _build_loop_d2() -> bytes:
    """0x000341DE..0x00034228 (74 B): 17-pin gpio_cfg_out(0x349C2)+gpio_outclr(0x34A3A) with mid-sequence 0x2E/0x2A -> return."""
    base = 0x000341DE
    special_va = 0x000341F6
    done_va = 0x0003420E
    pins_va = 0x00034214
    code = bytearray()
    code += encode_adr16(base + len(code), 4, pins_va)     # 341DE: adr r4, pins
    code += struct.pack("<H", 0x7820)                      # 341E0: ldrb r0, [r4, #0]
    code += struct.pack("<H", 0x3401)                      # 341E2: adds r4, #1
    code += struct.pack("<H", 0x28FE)                      # 341E4: cmp r0, #0xFE
    # bhs special_va (cond=2 -> 0xD200)
    off_bhs = (special_va - (base + len(code) + 4)) >> 1
    code += struct.pack("<H", 0xD200 | (off_bhs & 0xFF))   # 341E6: bhs special
    code += encode_bl(base + len(code), 0x000349C2)        # 341E8: bl 0x349C2
    code += struct.pack("<HH", 0xF814, 0x0C01)             # 341EC: ldrb.w r0, [r4, #-1]
    code += encode_bl(base + len(code), 0x00034A3A)        # 341F0: bl 0x34A3A
    code += encode_b16(base + len(code), 0x000341E0)       # 341F4: b loop
    assert base + len(code) == special_va
    # bne done_va (cond=1 -> 0xD100)
    off_bne = (done_va - (base + len(code) + 4)) >> 1
    code += struct.pack("<H", 0xD100 | (off_bne & 0xFF))   # 341F6: bne done
    code += struct.pack("<H", 0x2103)                      # 341F8: movs r1, #3
    code += struct.pack("<H", 0x202E)                      # 341FA: movs r0, #0x2E
    code += encode_bl(base + len(code), 0x0003495C)        # 341FC: bl 0x3495C
    code += struct.pack("<H", 0x202A)                      # 34200: movs r0, #0x2A
    code += encode_bl(base + len(code), 0x000349C2)        # 34202: bl 0x349C2
    code += struct.pack("<H", 0x202A)                      # 34206: movs r0, #0x2A
    code += encode_bl(base + len(code), 0x00034CA0)        # 34208: bl 0x34CA0
    code += encode_b16(base + len(code), 0x000341E0)       # 3420C: b loop
    assert base + len(code) == done_va
    code += struct.pack("<HH", 0xE8BD, 0x801C)             # 3420E: pop.w {r2, r3, r4, pc}
    code += struct.pack("<H", 0xBF00)                      # 34212: nop
    assert base + len(code) == pins_va
    code += bytes([
        0x2D, 0x2C, 0x2B, 0xFE,
        1, 0x1A, 0x28, 0x13, 0x17, 0x26, 0x27, 9, 10, 0x2F, 3, 0x1D, 0x1E, 0x1F,
        0xFF, 0x00,
    ])
    assert base + len(code) == 0x00034228
    return bytes(code)


def _build_loop_d3() -> bytes:
    """0x00039740..0x00039768 (40 B): 8-IRQ disable+clear loop -> b 0x397A0."""
    base = 0x00039740
    done_va = 0x00039758
    irqs_va = 0x0003975C
    code = bytearray()
    code += struct.pack("<H", 0xB430)                      # 39740: push {r4, r5}
    code += encode_adr16(base + len(code), 4, irqs_va)     # 39742: adr r4, irqs
    code += struct.pack("<H", 0x7820)                      # 39744: ldrb r0, [r4, #0]
    code += encode_cbz(base + len(code), 0, done_va)       # 39746: cbz r0, done
    code += encode_bl(base + len(code), 0x0002E5E8)        # 39748: bl 0x2E5E8
    code += struct.pack("<H", 0x7820)                      # 3974C: ldrb r0, [r4, #0]
    code += struct.pack("<H", 0x3401)                      # 3974E: adds r4, #1
    code += encode_bl(base + len(code), 0x0002E624)        # 39750: bl 0x2E624
    code += encode_b16(base + len(code), 0x00039744)       # 39754: b loop
    code += struct.pack("<H", 0xBF00)                      # 39756: nop
    assert base + len(code) == done_va
    code += struct.pack("<H", 0xBC30)                      # 39758: pop {r4, r5}
    code += encode_b16(base + len(code), 0x000397A0)       # 3975A: b 0x397A0
    assert base + len(code) == irqs_va
    code += bytes([1, 8, 9, 10, 11, 17, 28, 39, 0, 0, 0, 0])
    assert base + len(code) == 0x00039768
    return bytes(code)


def _build_loop_d4() -> bytes:
    """0x00039852..0x00039878 (38 B): 7-IRQ enable loop -> b 0x398A6."""
    base = 0x00039852
    done_va = 0x0003986A
    irqs_va = 0x00039870
    code = bytearray()
    code += struct.pack("<H", 0xB430)                      # 39852: push {r4, r5}
    code += encode_adr16(base + len(code), 4, irqs_va)     # 39854: adr r4, irqs
    code += struct.pack("<H", 0x7820)                      # 39856: ldrb r0, [r4, #0]
    code += encode_cbz(base + len(code), 0, done_va)       # 39858: cbz r0, done
    code += encode_bl(base + len(code), 0x0002E5E8)        # 3985A: bl 0x2E5E8
    code += struct.pack("<H", 0x7820)                      # 3985E: ldrb r0, [r4, #0]
    code += struct.pack("<H", 0x3401)                      # 39860: adds r4, #1
    code += encode_bl(base + len(code), 0x0002E6A4)        # 39862: bl 0x2E6A4
    code += encode_b16(base + len(code), 0x00039856)       # 39866: b loop
    code += struct.pack("<H", 0xBF00)                      # 39868: nop
    assert base + len(code) == done_va
    code += struct.pack("<H", 0xBC30)                      # 3986A: pop {r4, r5}
    code += encode_b16(base + len(code), 0x000398A6)       # 3986C: b 0x398A6
    code += struct.pack("<H", 0xBF00)                      # 3986E: nop (align 39870)
    assert base + len(code) == irqs_va
    code += bytes([1, 8, 9, 11, 17, 28, 39, 0])
    assert base + len(code) == 0x00039878
    return bytes(code)


def _build_loop_d5() -> bytes:
    """0x0003969E..0x000396C4 (38 B): 6-pin gpio_cfg_in_sense2(pin, 0, 3) -> b 0x396DA."""
    base = 0x0003969E
    done_va = 0x000396B2
    pins_va = 0x000396B8
    code = bytearray()
    code += struct.pack("<H", 0xB430)                      # 3969E: push {r4, r5}
    code += encode_adr16(base + len(code), 4, pins_va)     # 396A0: adr r4, pins
    code += struct.pack("<H", 0x7820)                      # 396A2: ldrb r0, [r4, #0]
    code += encode_cbz(base + len(code), 0, done_va)       # 396A4: cbz r0, done
    code += struct.pack("<H", 0x3401)                      # 396A6: adds r4, #1
    code += struct.pack("<H", 0x2100)                      # 396A8: movs r1, #0
    code += struct.pack("<H", 0x2203)                      # 396AA: movs r2, #3
    code += encode_bl(base + len(code), 0x00034A26)        # 396AC: bl 0x34A26
    code += encode_b16(base + len(code), 0x000396A2)       # 396B0: b loop
    assert base + len(code) == done_va
    code += struct.pack("<H", 0xBC30)                      # 396B2: pop {r4, r5}
    code += encode_b16(base + len(code), 0x000396DA)       # 396B4: b 0x396DA
    code += struct.pack("<H", 0xBF00)                      # 396B6: nop
    assert base + len(code) == pins_va
    code += bytes([5, 4, 0x22, 2, 0x1C, 0x0E, 0, 0, 0, 0, 0, 0])
    assert base + len(code) == 0x000396C4
    return bytes(code)


def _build_loop_d7_exact() -> bytes:
    """0x000397D4..0x00039800 (44 B): 9-pin sleep wake poll (exact order) -> r7, b 0x3983A."""
    base = 0x000397D4
    done_va = 0x000397F0
    pins_va = 0x000397F4
    code = bytearray()
    code += struct.pack("<H", 0xB430)                      # 397D4: push {r4, r5}
    code += struct.pack("<H", 0x2700)                      # 397D6: movs r7, #0
    code += encode_adr16(base + len(code), 4, pins_va)     # 397D8: adr r4, pins
    code += struct.pack("<H", 0x7825)                      # 397DA: ldrb r5, [r4, #0]
    code += encode_cbz(base + len(code), 5, done_va)       # 397DC: cbz r5, done
    code += struct.pack("<H", 0x3401)                      # 397DE: adds r4, #1
    code += struct.pack("<HH", 0xF025, 0x0080)             # 397E0: bic.w r0, r5, #0x80
    code += encode_bl(base + len(code), 0x00034C3C)        # 397E4: bl 0x34C3C
    code += struct.pack("<H", 0x09ED)                      # 397E8: lsrs r5, r5, #7
    code += struct.pack("<H", 0x4068)                      # 397EA: eors r0, r5
    code += struct.pack("<H", 0x4307)                      # 397EC: orrs r7, r0
    code += encode_b16(base + len(code), 0x000397DA)       # 397EE: b loop
    assert base + len(code) == done_va
    code += struct.pack("<H", 0xBC30)                      # 397F0: pop {r4, r5}
    code += encode_b16(base + len(code), 0x0003983A)       # 397F2: b 0x3983A
    assert base + len(code) == pins_va
    code += bytes([0x85, 0x84, 0xA2, 0x82, 0x9C, 0x8E, 0xA0, 0x21, 0x88, 0x00, 0x00, 0x00])
    assert base + len(code) == 0x00039800
    return bytes(code)


def _build_loop_d6() -> bytes:
    """0x00034178..0x0003419C (36 B): 6-pin gpio_cfg_in_sense(pin, 0, 3) -> b 0x341B4."""
    base = 0x00034178
    done_va = 0x0003418C
    pins_va = 0x00034190
    code = bytearray()
    code += struct.pack("<H", 0xB430)                      # 34178: push {r4, r5}
    code += encode_adr16(base + len(code), 4, pins_va)     # 3417A: adr r4, pins
    code += struct.pack("<H", 0x7820)                      # 3417C: ldrb r0, [r4, #0]
    code += encode_cbz(base + len(code), 0, done_va)       # 3417E: cbz r0, done
    code += struct.pack("<H", 0x3401)                      # 34180: adds r4, #1
    code += struct.pack("<H", 0x2100)                      # 34182: movs r1, #0
    code += struct.pack("<H", 0x2203)                      # 34184: movs r2, #3
    code += encode_bl(base + len(code), 0x00034A12)        # 34186: bl 0x34A12
    code += encode_b16(base + len(code), 0x0003417C)       # 3418A: b loop
    assert base + len(code) == done_va
    code += struct.pack("<H", 0xBC30)                      # 3418C: pop {r4, r5}
    code += encode_b16(base + len(code), 0x000341B4)       # 3418E: b 0x341B4
    assert base + len(code) == pins_va
    code += bytes([5, 4, 0x22, 2, 0x1C, 0x0E, 0, 0, 0, 0, 0, 0])
    assert base + len(code) == 0x0003419C
    return bytes(code)


def build_framesync_image(stock_img: bytes, *, txpower8: bool = False) -> tuple[bytes, dict]:
    assert len(stock_img) == SIZE
    blob, offsets = build_lossless_blob(stock_img)
    sections, symbols, _ = compile_framesync_elf()

    fn_table_exec = symbols["v2pro_table_exec"] & ~1
    fn_mode_exec = symbols["v2pro_mode_exec"] & ~1
    fn_0b86 = symbols["v2pro_0b86_overlay"] & ~1
    fn_burst_hook = symbols["fs_post_burst_hook"] & ~1

    mut = bytearray(stock_img)

    assert mut[HOOK_0B_CALL_SITE - BASE : HOOK_0B_CALL_SITE - BASE + 4] == encode_bl(HOOK_0B_CALL_SITE, STOCK_0B_HANDLER)
    assert mut[HOOK_BURST_CALL_SITE - BASE : HOOK_BURST_CALL_SITE - BASE + 4] == encode_bl(HOOK_BURST_CALL_SITE, STOCK_BURST_THUNK)
    for caller_va, _, old_dst in MODE_CALLERS:
        assert mut[caller_va - BASE : caller_va - BASE + 4] == encode_bl(caller_va, old_dst), f"mode caller drift @ {caller_va:#x}"
    assert mut[0x000374E0 - BASE : 0x000374E0 - BASE + 2] == encode_beq16(0x000374E0, 0x00037546)
    assert mut[0x00026100 - BASE : 0x00026200 - BASE] == bytes(256)

    for s_va, e_va in [
        (INIT_START, INIT_END),
        (MODE_TABLES[0][0], 0x0002E230),
        (0x000374E6, 0x000375AA),
        (0x000341DE, 0x000342C4),
        (0x00039740, 0x000397A0),
        (0x00039852, 0x000398A6),
        (0x0003969E, 0x000396DC),
        (0x00034178, 0x000341B4),
        (0x000397D4, 0x0003983A),
    ]:
        mut[s_va - BASE : e_va - BASE] = bytes(e_va - s_va)

    # 1. Init entry stub (0x2C858..0x2C864, 12 B) + compressed blob @ 0x2C864
    init_stub = encode_adr16(INIT_START, 0, TBL_BLOB_VA) + encode_bw(INIT_START + 2, fn_table_exec) + struct.pack("<HHH", 0xBF00, 0xBF00, 0xBF00)
    assert INIT_START + len(init_stub) == TBL_BLOB_VA
    mut[INIT_START - BASE : TBL_BLOB_VA - BASE] = init_stub
    mut[TBL_BLOB_VA - BASE : TBL_BLOB_VA - BASE + len(blob)] = blob

    # 2. 4x 8-byte mode stubs at 0x2D710..0x2D730 + redirect 5 caller BLs
    for idx in range(4):
        sva = MODE_STUB_VAS[idx]
        tva = TBL_BLOB_VA + offsets[f"M{idx}"]
        stub = encode_adrw_sub(sva, 0, tva) + encode_bw(sva + 4, fn_mode_exec)
        mut[sva - BASE : sva - BASE + 8] = stub
    for caller_va, midx, _ in MODE_CALLERS:
        mut[caller_va - BASE : caller_va - BASE + 4] = encode_bl(caller_va, MODE_STUB_VAS[midx])

    # 3. Install D1..D7 lossless loop replacements
    mut[0x000374E0 - BASE : 0x000374E0 - BASE + 2] = encode_beq16(0x000374E0, 0x000374EA)
    d1 = _build_loop_d1(TBL_BLOB_VA + offsets["D1"], fn_table_exec)
    mut[0x000374E6 - BASE : 0x000374E6 - BASE + len(d1)] = d1
    d2 = _build_loop_d2()
    mut[0x000341DE - BASE : 0x000341DE - BASE + len(d2)] = d2
    d3 = _build_loop_d3()
    mut[0x00039740 - BASE : 0x00039740 - BASE + len(d3)] = d3
    d4 = _build_loop_d4()
    mut[0x00039852 - BASE : 0x00039852 - BASE + len(d4)] = d4
    d5 = _build_loop_d5()
    mut[0x0003969E - BASE : 0x0003969E - BASE + len(d5)] = d5
    d6 = _build_loop_d6()
    mut[0x00034178 - BASE : 0x00034178 - BASE + len(d6)] = d6
    d7 = _build_loop_d7_exact()
    mut[0x000397D4 - BASE : 0x000397D4 - BASE + len(d7)] = d7

    # 4. Place compiled ELF sections into their verified slots
    for sec_name, sec_bytes in sections.items():
        va, max_len = ELF_SLOTS[sec_name]
        assert len(sec_bytes) <= max_len
        mut[va - BASE : va - BASE + len(sec_bytes)] = sec_bytes

    # 5. Install 0B:86 hook and motion_burst_poll Frame Sync hook
    mut[HOOK_0B_CALL_SITE - BASE : HOOK_0B_CALL_SITE - BASE + 4] = encode_bl(HOOK_0B_CALL_SITE, fn_0b86)
    mut[HOOK_BURST_CALL_SITE - BASE : HOOK_BURST_CALL_SITE - BASE + 4] = encode_bl(HOOK_BURST_CALL_SITE, fn_burst_hook)

    # 6. Bump internal firmware version (00:81 / 00:87) from v2.01.01 -> v2.99.00
    assert mut[INTERNAL_VER_VA - BASE : INTERNAL_VER_VA - BASE + 3] == INTERNAL_VER_STOCK
    mut[INTERNAL_VER_VA - BASE : INTERNAL_VER_VA - BASE + 3] = INTERNAL_VER_PATCHED

    # 7. Optional +8 dBm RADIO->TXPOWER unlock (stock +4 dBm -> +8 dBm)
    if txpower8:
        for va in TXPOWER_PATCH_VAS:
            assert mut[va - BASE : va - BASE + 2] == b"\x04\x21", f"TXPOWER drift @ {va:#x}"
            mut[va - BASE : va - BASE + 2] = b"\x08\x21"

    assert len(mut) == SIZE
    meta = {
        "blob_len": len(blob),
        "blob_offsets": offsets,
        "section_sizes": {k: len(v) for k, v in sections.items()},
        "total_code_bytes": sum(len(v) for v in sections.values()),
        "symbols": {k: symbols[k] for k in ("fs_post_burst_hook", "fs_cmd_handler", "v2pro_0b86_overlay", "v2pro_table_exec", "v2pro_mode_exec", "fs_invalidate_cur_p")},
        "dev2_sha256": hashlib.sha256(mut).hexdigest(),
    }
    return bytes(mut), meta


def _calc_pe_checksum(data: bytes) -> int:
    pe_off, = struct.unpack_from("<I", data, 0x3C)
    csum_off = pe_off + 24 + 64
    total = 0
    for i in range(0, len(data), 2):
        if i == csum_off or i == csum_off + 2:
            continue
        w = data[i] | ((data[i + 1] << 8) if i + 1 < len(data) else 0)
        total += w
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFFFFFF


def build_sfx(official_exe: Path, output_exe: Path, dev2_target: bytes | None, gate_ver: str) -> dict:
    if output_exe.exists():
        raise FileExistsError(f"Output already exists; choose a new path to preserve the existing artifact: {output_exe}")
    if not official_exe.is_file():
        raise RuntimeError(f"Official input not found: {official_exe}")
    if official_exe.resolve() == output_exe.resolve():
        raise ValueError(f"Output path must not be the same file as official input: {output_exe}")
    raw = official_exe.read_bytes()
    if not (hashlib.sha256(raw).hexdigest().lower() == "7960d9ea4ff60f59de92c632bd86a92aee5714c908bf75361323eb07f2467626"):
        raise RuntimeError("Official V2Pro EXE SHA-256 mismatch")
    orig_zip_len, = struct.unpack_from("<Q", raw, ZIP_LEN_OFFSET)
    old_zip = zipfile.ZipFile(io.BytesIO(raw[ZIP_START_OFFSET : ZIP_START_OFFSET + orig_zip_len]), "r")
    res_bytes = old_zip.read("DeviceUpdater.resources")
    entries = parse_dotnet_resources(res_bytes)
    off_dev1 = decode_ihex(entries, "Dev1FWLine")
    off_dev2 = decode_ihex(entries, "Dev2FWLine")
    assert len(off_dev2) == SIZE

    dev2_ver = entries["DevFWVer2"]
    assert dev2_ver["val"] == STOCK_VER and len(gate_ver) == dev2_ver["str_len"]
    res_mut = bytearray(res_bytes)
    so = dev2_ver["str_offset"]
    res_mut[so : so + len(gate_ver)] = gate_ver.encode("utf-8")

    patched_lines = 0
    if dev2_target is not None:
        old_items = sorted((int(k[10:]), entries[k]) for k in entries if k.startswith("Dev2FWLine") and k[10:].isdigit())
        cur = 0
        for _, ent in old_items:
            s = ent["val"].strip()
            assert s.startswith(":"), f"Invalid Intel HEX prefix: {s[:20]}"
            rec = bytes.fromhex(s[1:])
            assert len(rec) >= 5 and len(rec) == 5 + rec[0] and (sum(rec) & 0xFF) == 0, f"Invalid Intel HEX record: {s[:20]}"
            n, addr, kind, payload = rec[0], int.from_bytes(rec[1:3], "big"), rec[3], rec[4:-1]
            if kind == 2: cur = int.from_bytes(payload, "big") << 4; continue
            if kind == 4: cur = int.from_bytes(payload, "big") << 16; continue
            if kind != 0: continue
            va = cur + addr
            if BASE <= va < BASE + len(dev2_target):
                np = dev2_target[va - BASE : va - BASE + n]
                if np != payload:
                    raw_rec = bytes([len(np), (addr >> 8) & 0xFF, addr & 0xFF, 0]) + np
                    csum = (-sum(raw_rec)) & 0xFF
                    new_line = ":" + (raw_rec + bytes([csum])).hex().upper()
                    assert len(new_line) == ent["str_len"]
                    res_mut[ent["str_offset"] : ent["str_offset"] + ent["str_len"]] = new_line.encode("ascii")
                    patched_lines += 1

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as nz:
        for info in old_zip.infolist():
            data = bytes(res_mut) if info.filename == "DeviceUpdater.resources" else old_zip.read(info.filename)
            zi = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            nz.writestr(zi, data, compress_type=info.compress_type)
    zip_bytes = zbuf.getvalue()

    sfx_mut = bytearray(raw[:ZIP_START_OFFSET])
    struct.pack_into("<Q", sfx_mut, ZIP_LEN_OFFSET, len(zip_bytes))
    pe_off, = struct.unpack_from("<I", sfx_mut, 0x3C)
    opt_magic, = struct.unpack_from("<H", sfx_mut, pe_off + 24)
    dd_off = pe_off + 24 + (96 if opt_magic == 0x10B else 112)
    struct.pack_into("<II", sfx_mut, dd_off + 32, 0, 0)
    final_exe = bytearray(sfx_mut) + zip_bytes
    csum_off = pe_off + 24 + 64
    struct.pack_into("<I", final_exe, csum_off, _calc_pe_checksum(final_exe))

    output_exe.parent.mkdir(parents=True, exist_ok=True)
    tmp_out, tmp_stream, tmp_identity = create_owned_temp(output_exe)
    try:
        with tmp_stream as f:
            f.write(final_exe)
            f.flush()
            os.fsync(f.fileno())
        rb = tmp_out.read_bytes()
        assert _calc_pe_checksum(rb) == struct.unpack_from("<I", rb, csum_off)[0]
        rb_zlen, = struct.unpack_from("<Q", rb, ZIP_LEN_OFFSET)
        rb_zip = zipfile.ZipFile(io.BytesIO(rb[ZIP_START_OFFSET : ZIP_START_OFFSET + rb_zlen]), "r")
        assert rb_zip.testzip() is None
        rb_ent = parse_dotnet_resources(rb_zip.read("DeviceUpdater.resources"))
        assert rb_ent["DevFWVer2"]["val"] == gate_ver
        assert decode_ihex(rb_ent, "Dev1FWLine") == off_dev1
        rb_dev2 = decode_ihex(rb_ent, "Dev2FWLine")
        expected_dev2 = off_dev2 if dev2_target is None else dev2_target
        assert rb_dev2 == expected_dev2
        # Atomically install without replacing an existing candidate (same-directory hard link).
        os.link(tmp_out, output_exe)
    finally:
        cleanup_owned_temp(tmp_out, tmp_identity)
    return {
        "path": str(output_exe), "size": len(rb),
        "sha256": hashlib.sha256(rb).hexdigest(),
        "gate_ver": gate_ver, "patched_lines": patched_lines,
        "dev2_diff_bytes": sum(1 for a, b in zip(off_dev2, rb_dev2) if a != b),
        "dev2_sha256": hashlib.sha256(rb_dev2).hexdigest(),
    }



def publish_output_pair(staged_paths: list[Path], final_paths: list[Path], marker_path: Path) -> None:
    records = []
    expected = {}
    for path in staged_paths:
        raw = path.read_bytes()
        record = {"name": path.name, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        records.append(record)
        expected[path.name] = (len(raw), record["sha256"])
    marker_bytes = (json.dumps({"status": "VERIFIED_COMPLETE", "artifacts": records},
                               ensure_ascii=False, indent=2)).encode("utf-8")

    def verify(path: Path) -> None:
        raw = path.read_bytes()
        size, digest = expected[path.name]
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
            raise RuntimeError("Output-set readback mismatch: " + str(path))

    publish_verified_outputs(staged_paths, final_paths, marker_path, marker_bytes, verify)

def main() -> None:
    ap = argparse.ArgumentParser(description="Build Viper V2 Pro full hardware Frame Sync firmware EXE")
    ap.add_argument("--official", required=True, help="Path to stock Viper V2 Pro v2.01.01_r1 updater EXE")
    ap.add_argument("--out-dir", default=str(HERE / "out"), help="Output directory")
    ap.add_argument("--txpower8", action="store_true", help="Unlock nRF52840 RADIO->TXPOWER from +4 dBm to +8 dBm")
    args = ap.parse_args()

    official_exe = Path(args.official)
    out_dir = Path(args.out_dir)
    stock_dev2 = load_stock_dev2(official_exe)
    patched_dev2, meta = build_framesync_image(stock_dev2, txpower8=args.txpower8)
    print("BUILD META:", meta)

    tag = "_MaxRF8dBm" if args.txpower8 else ""
    out_dir.mkdir(parents=True, exist_ok=True)
    fs_out = out_dir / f"ViperV2Pro_00A600A5_FrameSync{tag}_v{UPGRADE_GATE_VER}.exe"
    rb_out = out_dir / f"ViperV2Pro_00A600A5_Rollback_v{STOCK_VER}.exe"
    with tempfile.TemporaryDirectory(prefix=".r3-v2pro-", dir=out_dir) as stage_dir:
        stage = Path(stage_dir)
        staged_fs, staged_rb = stage / fs_out.name, stage / rb_out.name
        r_fs = build_sfx(official_exe, staged_fs, patched_dev2, UPGRADE_GATE_VER)
        r_rb = build_sfx(official_exe, staged_rb, None, ROLLBACK_GATE_VER)
        publish_output_pair([staged_fs, staged_rb], [fs_out, rb_out],
                             out_dir / f"{fs_out.stem}-build-complete.json")
    r_fs["path"] = str(fs_out)
    r_rb["path"] = str(rb_out)
    print("FRAMESYNC:", r_fs)
    print("ROLLBACK :", r_rb)
    print("V2PRO_FRAMESYNC_EXE_VERIFIED_OK")


if __name__ == "__main__":
    main()
