"""Independent offline tests. Run: python -E -B -X utf8 -m unittest discover -s dav4 -v"""
from __future__ import annotations

import os
import struct
import unittest
from pathlib import Path
from unittest.mock import patch as mock_patch

try:
    from . import engine as e
except ImportError:
    import engine as e

try:
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
except ImportError:
    Cs = None


def original_path() -> Path:
    override = os.environ.get("DAV4_STOCK")
    if override:
        return Path(override)
    matches = list((Path.home() / "Downloads").glob(
        "*/DeathAdderV4Pro_00BF00BE_FirmwareUpdater_v1.21.00_r1.exe"))
    if len(matches) != 1:
        raise RuntimeError("Set DAV4_STOCK to the pinned original updater or raw 00BE radio")
    return matches[0]


def capstone_program(image: bytes) -> dict:
    """Independent decoder: Capstone, not the engine's Thumb decoder."""
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    start, end = 0x0E0847D4, 0x0E084964
    off = start - e.RADIO_BASE
    return {i.address: (i.mnemonic.split(".")[0], i.op_str, i.size)
            for i in md.disasm(image[off:off + end - start], start)}


def capstone_probe(program: dict, start: int, x: int, y: int, cached: int):
    """Second interpreter over Capstone's textual instructions."""
    regs = {"r0": x, "r1": y, "r2": cached}
    pc, carry, zero = start, False, False
    for _ in range(80):
        op, args, size = program[pc]
        parts = args.split(", ")
        nxt = pc + size
        if op == "movw":
            regs[parts[0]] = int(parts[1][1:], 0)
        elif op == "ldr":
            regs[parts[0]] = 0  # pointer value is irrelevant to this mock
        elif op == "ldrb":
            if args != "r2, [r4]":
                raise AssertionError((hex(pc), op, args))
            regs["r2"] = cached
        elif op == "cmp":
            a = regs[parts[0]]
            b = int(parts[1][1:], 0) if parts[1].startswith("#") else regs[parts[1]]
            carry, zero = a >= b, a == b
        elif op in ("beq", "bne", "bhi", "bls"):
            take = {"beq": zero, "bne": not zero,
                    "bhi": carry and not zero, "bls": not carry or zero}[op]
            if take:
                nxt = int(args[1:], 0)
        elif op == "bl":
            next_op, next_args, _ = program[nxt]
            if next_op != "movs" or not next_args.startswith("r3, #"):
                raise AssertionError((hex(pc), next_op, next_args))
            return int(next_args.split("#")[1], 0), True
        elif op == "pop":
            return cached, False
        else:
            raise AssertionError((hex(pc), op, args))
        pc = nxt
    raise AssertionError("dispatch did not terminate")


class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = original_path()
        cls.stock = e.load(cls.path)

    def test_stock_identity_and_default(self):
        self.assertEqual(len(self.stock), 201412)
        self.assertEqual(e._sha(self.stock), e.RADIO_SHA256)
        self.assertEqual(e.patch(self.stock, 4000), self.stock)
        report = e.verify(self.stock, self.stock, 4000)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["changed_instructions"], [])

    def test_raw_input_and_reject_unknown(self):
        with mock_patch.object(Path, "read_bytes", return_value=self.stock):
            self.assertEqual(e.load(Path("unused")), self.stock)
        with mock_patch.object(Path, "read_bytes", return_value=b"wrong"):
            with self.assertRaises(ValueError):
                e.load(Path("unused"))
        with self.assertRaises(ValueError):
            e.patch(self.stock[:-1], 4000)
        corrupt = bytearray(self.stock)
        corrupt[123] ^= 1
        with self.assertRaises(ValueError):
            e.patch(bytes(corrupt), 4000)

    def test_independent_thresholds_and_allowlist(self):
        for low, high in ((3200, 12000), (4096, 16000), (4800, 9000),
                          (2000, 8000), (4000, 10001), (3600, 10000),
                          (6400, 12000), (8000, 16000),
                          (1, 2), (255, 65535)):
            with self.subTest(low=low, high=high):
                candidate = e.patch(self.stock, low, high)
                report = e.verify(self.stock, candidate, low, high)
                self.assertTrue(report["ok"], report)
                self.assertGreater(report["thumb_probe_cases"], 0)
                allowed = {a - e.RADIO_BASE + n for a in e._ALL_SITES for n in range(4)}
                self.assertTrue(all(i in allowed for i, (a, b) in
                                    enumerate(zip(self.stock, candidate)) if a != b))

    def test_invalid_arguments(self):
        for low, high in ((0, 10000), (-1, 10000), (4000, 4000),
                          (4001, 4000), (1, 65536), (True, 10000),
                          (4000, False), (5000, 10000), ("4000", 10000)):
            with self.subTest(low=low, high=high):
                with self.assertRaises(ValueError):
                    e.patch(self.stock, low, high)
                self.assertFalse(e.verify(self.stock, self.stock, low, high)["ok"])

    def test_tampering(self):
        candidate = e.patch(self.stock, 3200, 12000)
        for offset in (0, 123, len(candidate) - 1,
                       0x0E0847E6 - e.RADIO_BASE,  # opcode/register
                       0x0E0847EC - e.RADIO_BASE + 2,  # axis immediate
                       0x0E08491C - e.RADIO_BASE + 2):  # high minus one
            changed = bytearray(candidate)
            changed[offset] ^= 1
            self.assertFalse(e.verify(self.stock, bytes(changed), 3200, 12000)["ok"])
        self.assertFalse(e.verify(self.stock, candidate[:-1], 3200, 12000)["ok"])
        self.assertFalse(e.verify(self.stock, candidate, 3200, 12001)["ok"])
        self.assertFalse(e.verify(self.stock, candidate, 4000, 12000)["ok"])

    @unittest.skipIf(Cs is None, "Capstone not installed; independent disassembly not run")
    def test_capstone_all_cmp_immediates_and_movw_samples(self):
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        # Decode all legal CMP.W immediate encodings independently.  Construct
        # the instruction fields directly, without calling the encoder.
        for imm in range(4096):
            if imm in (0x100, 0x200, 0x300):
                continue
            for reg in (0, 1):
                raw = struct.pack("<HH", 0xF1B0 | ((imm >> 11) << 10) | reg,
                                  0x0F00 | (((imm >> 8) & 7) << 12) | (imm & 255))
                ins, = md.disasm(raw, 0x1000)
                actual_reg, actual_imm = e._decode_cmp(raw)
                self.assertEqual(ins.mnemonic, "cmp.w")
                self.assertEqual(ins.op_str.split(", ")[0], f"r{actual_reg}")
                self.assertEqual(int(ins.op_str.split("#")[1], 0) & 0xFFFFFFFF, actual_imm)
                self.assertEqual(actual_reg, reg)
        for value in (0, 1, 255, 256, 3999, 10000, 32768, 65534, 65535):
            raw = e._encode_movw(value)
            ins, = md.disasm(raw, 0x1000)
            self.assertEqual((ins.mnemonic, ins.op_str),
                             ("movw", f"r3, #{value:#x}" if value > 9 else f"r3, #{value}"))
            self.assertEqual(e._decode_movw(raw), value)

    @unittest.skipIf(Cs is None, "Capstone not installed; independent disassembly not run")
    def test_capstone_actual_machine_code(self):
        routes = (
            (0x0E0847D6, 11, 12, 13, False),
            (0x0E084800, 11, 12, 13, False),
            (0x0E084836, 2, 3, 4, False),
            (0x0E08486E, 5, 6, 7, False),
            (0x0E084894, 8, 9, 10, False),
            (0x0E0848D6, 0, 1, 1, False),
            (0x0E08491C, 2, 3, 4, True),
        )
        for low, high in ((4000, 10000), (3200, 12000), (4800, 9000), (4096, 16000)):
            program = capstone_program(e.patch(self.stock, low, high))
            points = (0, low - 1, low, low + 1, high - 1, high, high + 1, 65535)
            for start, base, middle, upper, inclusive in routes:
                for x in points:
                    for y in points:
                        max_xy = max(x, y)
                        is_upper = start != 0x0E0848D6 and (
                            max_xy >= high if inclusive else max_xy > high)
                        expected = upper if is_upper else middle if max_xy > low else base
                        for cached in (255, expected):
                            actual = capstone_probe(program, start, x, y, cached)
                            self.assertEqual(actual, (expected, cached != expected),
                                             (low, high, hex(start), x, y, cached))


if __name__ == "__main__":
    unittest.main()
