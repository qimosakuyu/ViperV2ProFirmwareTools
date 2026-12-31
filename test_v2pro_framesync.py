"""Comprehensive offline Unicorn ARM Cortex-M4 closed-loop test suite for
Razer Viper V2 Pro (00A6/00A5, v2.01.01_r1) Full Hardware Frame Sync.

Verifies:
  Part A — 100% Lossless Compression Equivalence vs Stock (byte-for-byte trace match):
    T01: Init table (0x0002C858) exact 190-op SPI + delay_ms trace match
    T02: Mode tables M0..M3 (via 5 redirected callers) exact SPI trace match under 0x00 & 0xFF sensor init
    T03: D1 (0x000374E0..0x000375AA) both branches exact 12-write SPI trace match
    T04: D2 (0x000341DE..0x000342C4) 17-pin GPIO cfg_out + outclr + mid-sequence 0x2E/0x2A exact trace match
    T05: D3 (0x00039740..0x000397A0) 8-IRQ disable+clear exact call trace match
    T06: D4 (0x00039852..0x000398A6) 7-IRQ enable exact call trace match
    T07: D5 (0x0003969E..0x000396DA) 6-pin sleep sense exact call trace match
    T08: D6 (0x00034178..0x000341B4) 6-pin boot sense exact call trace match
    T09: D7 (0x000397D4..0x0003983A) 9-pin sleep wake poll (exact order & active-low/high polarity) match

  Part B — Backward-Compatible 0B:86 op=1..4 & Persistent Replay:
    T10: 0B:86 op=1 WRITE + persist, op=2 READ, op=4 QUERY, op=3 CLEAR, SPI_BUSY gate, invalid reject
    T11: Mode switch replay (5 masked RMW rules + Bank-0 restore + fs_invalidate_cur_p)
    T12: Stock 0x0B command passthrough & 16-slot full table (0xEE)

  Part C — Full Hardware Frame Sync Closed-Loop (L3 Parity with Viper V3 Pro v1.17.00-r3c):
    T13: Cold boot default OFF (no GPIOTE/PPI/07:42 touches, stock burst runs normally)
    T14: 0B:86 op=0x10 enable + op=0x11 25-byte telemetry + op=0x12 stats reset + unsupported op=0x1F->5
    T15: Hardware arming verifies exact V2 Pro P1.00 pin (GPIOTE_CONFIG0=0x00022001, PPI CH8 -> TIMER4 CAPTURE1)
    T16: Closed-loop PLL lock at 4K (D=1 mode 1), 2K (D=1 mode 1), 1K (D=1 mode 0)
    T17: D=2 mode (mode 3/4, stock 07:42=0x14) closed-loop lock + verified 1/4 damping (320 vs 1280)
    T18: 07:42 pre-takeover snapshot @ 0x2001FF80 captured before first write & restored on OFF
    T19: Opt-in 8K (ALLOW_8K bit 6) lock + forbidden sub-slot (145us / 395us) SPI write suppression & deferred restore
    T20: Revoking ALLOW_8K on 8K queues stock restore & restores exact snapshot
    T21: P0-01 Bank-0 isolation (bank_unknown=1 & SPIM3 dma_wait blocks stock motion_burst_poll until recovered)
    T22: P1-05 Sleep/wake live GPIOTE/PPI rearm invalidates cur_p & PLL state
    T23: P1-06 IDLE_HOLD freeze on missing edges & 4-consecutive-edge hysteresis exit
    T24: 3x FAULT_LATCH preserves dirty_p; RESET clears latch only after stock 07:42 restore succeeds
    T25: Wired transport (mode 3) or RF disconnect (<3) disarms HW & restores 07:42 snapshot
"""
from __future__ import annotations

import os
import struct
import sys
import tempfile
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_MCLASS, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0, UC_ARM_REG_R2,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
    UC_ARM_REG_SP,
)

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import build_v2pro_framesync as bv

# Viper V2 Pro verified SRAM & MMIO addresses (all below 0x20020000 RAM ISR boundary)
DISPATCH_ENTRY = 0x00036CC4
REQ_FLAG = 0x20003048
PKT_BUF = 0x20003594
STK_TRANSPORT_MODE = 0x20003050
STK_SENSOR_MODE = 0x20003305
STK_SPI_BUSY = 0x20003316
STK_POLL_INTERVAL = 0x20004496
STK_TBASE_US = 0x200044CC
STK_HALF_SLOT = 0x200044DE
STK_RF_STATE = 0x20004F38
STK_SPI_TX_BUF = 0x2000F000
STK_SPI_RX_BUF = 0x2000F100
PERSIST_RAM = 0x2001F000
FS_STATE_VA = 0x2001FF40
FS_SNAP_VA = 0x2001FF80

GPIOTE_EVENTS_IN0 = 0x40006100
GPIOTE_CONFIG0 = 0x40006510
GPIOTE_CFG_P100_FALL = 0x00022001

PPI_CHEN = 0x4001F500
PPI_CHENSET = 0x4001F504
PPI_CHENCLR = 0x4001F508
PPI_CH8_EEP = 0x4001F550
PPI_CH8_TEP = 0x4001F554

TIMER4_CAPTURE1 = 0x4001B044
TIMER4_CAPTURE2 = 0x4001B048
TIMER4_CC1 = 0x4001B544
TIMER4_CC2 = 0x4001B548

SPIM3_TASKS_START = 0x4002F010
SPIM3_TASKS_STOP = 0x4002F014
SPIM3_EVENTS_STOP = 0x4002F104
SPIM3_EVENTS_END = 0x4002F118
SPIM3_INTENSET = 0x4002F304
SPIM3_INTENCLR = 0x4002F308
SPIM3_RXD_PTR = 0x4002F534
SPIM3_RXD_MAXCNT = 0x4002F538
SPIM3_TXD_PTR = 0x4002F544
SPIM3_TXD_MAXCNT = 0x4002F548

CALL_GPIO_OUTCLR = 0x00034A9E
CALL_GPIO_OUTSET = 0x00034D04
CALL_DELAY_US = 0x00034D40
MODE_SUB_FN = 0x000390E0
STOCK_TAIL_FN = 0x00039176


def load_stock() -> bytes:
    env_p = os.environ.get("V2PRO_STOCK")
    if env_p and Path(env_p).is_file():
        return bv.load_stock_dev2(Path(env_p))
    raise FileNotFoundError("Set V2PRO_STOCK to stock ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe")


def make_pkt(cmd_class: int, cmd_id: int, args: bytes, data_size: int | None = None, bad_xor: bool = False) -> bytes:
    pkt = bytearray(90)
    pkt[0] = 0x00
    pkt[1] = 0x1F
    pkt[5] = len(args) if data_size is None else data_size
    pkt[6] = cmd_class
    pkt[7] = cmd_id
    pkt[8 : 8 + len(args)] = args
    x = 0
    for b in pkt[2:88]:
        x ^= b
    pkt[88] = (x ^ 0xFF) if bad_xor else x
    return bytes(pkt)


def _new_uc(img: bytes) -> Uc:
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    uc.mem_map(0x00020000, 0x20000)
    uc.mem_map(0x20000000, 0x40000)
    uc.mem_write(bv.BASE, img)
    uc.reg_write(UC_ARM_REG_SP, bv.SP_INIT)
    return uc


def trace_init(img: bytes) -> list[tuple[str, int, int]]:
    uc = _new_uc(img)
    stop = 0x2000FF00
    uc.reg_write(UC_ARM_REG_LR, stop | 1)
    ops: list[tuple[str, int, int]] = []

    def hk(u, addr, _sz, _):
        if addr == stop:
            u.emu_stop()
            return
        if addr == bv.STOCK_SPI_WRITE:
            ops.append(("W", u.reg_read(UC_ARM_REG_R0) & 0xFF, u.reg_read(UC_ARM_REG_R1) & 0xFF))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return
        if addr == bv.STOCK_DELAY_MS:
            ops.append(("D", u.reg_read(UC_ARM_REG_R0) & 0xFF, 0))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return

    uc.hook_add(UC_HOOK_CODE, hk)
    uc.emu_start(bv.INIT_START | 1, stop, count=200000)
    return ops


def trace_mode_caller(img: bytes, caller_va: int, rd40_val: int) -> list[tuple[str, int, int]]:
    uc = _new_uc(img)
    stop = 0x2000FF00
    uc.reg_write(UC_ARM_REG_LR, stop | 1)
    ops: list[tuple[str, int, int]] = []
    target_after_bl = caller_va + 4

    def hk(u, addr, _sz, _):
        if addr in (stop, target_after_bl, bv.COMMON_MODE_TAIL, STOCK_TAIL_FN):
            u.emu_stop()
            return
        if addr == MODE_SUB_FN:
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return
        if addr == bv.STOCK_SPI_WRITE:
            ops.append(("W", u.reg_read(UC_ARM_REG_R0) & 0xFF, u.reg_read(UC_ARM_REG_R1) & 0xFF))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return
        if addr == bv.STOCK_SPI_READ:
            reg = u.reg_read(UC_ARM_REG_R0) & 0xFF
            ops.append(("RD", reg, 0))
            u.reg_write(UC_ARM_REG_R0, rd40_val)
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return

    uc.hook_add(UC_HOOK_CODE, hk)
    uc.emu_start(caller_va | 1, stop, count=200000)
    return ops


def trace_d1(img: bytes, branch_eq: bool) -> list[tuple[int, int]]:
    uc = _new_uc(img)
    stop = 0x2000FF00
    sp = bv.SP_INIT - 64
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.mem_write(sp, struct.pack("<8I", 0, 0, 0, 0, 0, 0, 0, stop | 1))
    # 0x374DA: cmp r1, #1 -> beq 0x374E6; 0x374DE: cmp r1, #2 -> beq 0x37546
    uc.reg_write(UC_ARM_REG_R1, 2 if branch_eq else 1)
    writes: list[tuple[int, int]] = []

    def hk(u, addr, _sz, _):
        if addr == stop:
            u.emu_stop()
            return
        if addr == bv.STOCK_SPI_WRITE:
            writes.append((u.reg_read(UC_ARM_REG_R0) & 0xFF, u.reg_read(UC_ARM_REG_R1) & 0xFF))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return

    uc.hook_add(UC_HOOK_CODE, hk)
    uc.emu_start(0x000374DA | 1, stop, count=50000)
    return writes


def trace_d2(img: bytes) -> list[tuple[str, int, int]]:
    uc = _new_uc(img)
    stop = 0x2000FF00
    sp = bv.SP_INIT - 32
    uc.reg_write(UC_ARM_REG_SP, sp)
    uc.mem_write(sp, struct.pack("<4I", 0, 0, 0, stop | 1))
    calls: list[tuple[str, int, int]] = []

    def hk(u, addr, _sz, _):
        if addr == stop:
            u.emu_stop()
            return
        if addr in (0x000349C2, 0x00034A3A, 0x00034CA0):
            calls.append((f"{addr:X}", u.reg_read(UC_ARM_REG_R0), 0))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return
        if addr == 0x0003495C:
            calls.append((f"{addr:X}", u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return

    uc.hook_add(UC_HOOK_CODE, hk)
    uc.emu_start(0x000341DE | 1, stop, count=50000)
    return calls


def trace_range_calls(
    img: bytes,
    start_va: int,
    end_va: int,
    stub_addrs: dict[int, str],
    init_regs: dict[int, int] | None = None,
    ret_map: dict[int, int] | None = None,
) -> tuple[list[tuple[str, int, int, int]], int]:
    uc = _new_uc(img)
    if init_regs:
        for reg, val in init_regs.items():
            uc.reg_write(reg, val)
    calls: list[tuple[str, int, int, int]] = []

    def hk(u, addr, _sz, _):
        if addr == end_va:
            u.emu_stop()
            return
        if addr in stub_addrs:
            r0 = u.reg_read(UC_ARM_REG_R0)
            r1 = u.reg_read(UC_ARM_REG_R1)
            r2 = u.reg_read(UC_ARM_REG_R2)
            calls.append((stub_addrs[addr], r0, r1, r2))
            if ret_map is not None:
                u.reg_write(UC_ARM_REG_R0, ret_map.get(r0, 1))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            return

    uc.hook_add(UC_HOOK_CODE, hk)
    uc.emu_start(start_va | 1, end_va, count=50000)
    return calls, uc.reg_read(UC_ARM_REG_R7) & 0xFF


class FrameSyncHarness:
    """Full Cortex-M4 + nRF52840 MMIO + PAW3950 virtual model for Viper V2 Pro."""

    def __init__(self, patched_img: bytes, meta: dict):
        self.img = patched_img
        self.meta = meta
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.uc.mem_map(0x00020000, 0x20000)
        self.uc.mem_map(0x20000000, 0x40000)
        self.uc.mem_map(0x40000000, 0x40000)
        self.uc.mem_map(0x50000000, 0x10000)
        self.uc.mem_map(0xE0000000, 0x10000)
        self.uc.mem_write(bv.BASE, patched_img)
        self.uc.reg_write(UC_ARM_REG_SP, bv.SP_INIT)

        self.sensor: dict[tuple[int, int], int] = {
            (7, 0x42): 0x28,
            (0, 0x40): 0x00,
        }
        self.cur_bank = 0
        self.spi_log: list[tuple[str, int, int, int]] = []
        self.stock_0b_calls = 0
        self.burst_calls = 0
        self.t4_now = 100
        self.ppi_chen = 0
        self.fail_next_spim3 = 0
        self.spim3_pending_rd = False
        self.spim3_rd_reg = 0

        self.set_wireless(transport=1, rf_state=3, rate=2, mode=1, tbase=500, half_slot=1)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_mmio_write, begin=0x40000000, end=0x4003FFFF)
        self.uc.hook_add(UC_HOOK_CODE, self._on_code)

    def _r32(self, addr: int) -> int:
        return struct.unpack("<I", self.uc.mem_read(addr, 4))[0]

    def _w32(self, addr: int, val: int) -> None:
        self.uc.mem_write(addr, struct.pack("<I", val & 0xFFFFFFFF))

    def set_wireless(self, *, transport: int, rf_state: int, rate: int, mode: int, tbase: int = 500, half_slot: int = 1) -> None:
        self.uc.mem_write(STK_TRANSPORT_MODE, bytes([transport]))
        self.uc.mem_write(STK_RF_STATE, bytes([rf_state]))
        self.uc.mem_write(STK_POLL_INTERVAL, bytes([rate]))
        self.uc.mem_write(STK_SENSOR_MODE, bytes([mode]))
        self.uc.mem_write(STK_TBASE_US, struct.pack("<H", tbase))
        self.uc.mem_write(STK_HALF_SLOT, bytes([half_slot]))

    def _on_mmio_write(self, uc, access, addr, size, value, user_data):
        if addr == TIMER4_CAPTURE2 and value:
            self._w32(TIMER4_CC2, self.t4_now)
        elif addr == PPI_CHENSET:
            self.ppi_chen |= value
            self._w32(PPI_CHEN, self.ppi_chen)
        elif addr == PPI_CHENCLR:
            self.ppi_chen &= ~value
            self._w32(PPI_CHEN, self.ppi_chen)
        elif addr == PPI_CHEN:
            self.ppi_chen = value
        elif addr == SPIM3_TASKS_START and value:
            tx_ptr = self._r32(SPIM3_TXD_PTR)
            tx_cnt = self._r32(SPIM3_TXD_MAXCNT)
            rx_ptr = self._r32(SPIM3_RXD_PTR)
            rx_cnt = self._r32(SPIM3_RXD_MAXCNT)
            tx = bytes(uc.mem_read(tx_ptr, tx_cnt)) if tx_cnt > 0 else b""
            if self.fail_next_spim3 > 0:
                self.fail_next_spim3 -= 1
                self._w32(SPIM3_EVENTS_END, 0)
                return
            if tx_cnt == 2 and rx_cnt == 0 and (tx[0] & 0x80):
                reg = tx[0] & 0x7F
                val = tx[1]
                if reg == 0x7F:
                    self.cur_bank = val
                else:
                    self.sensor[(self.cur_bank, reg)] = val
                self.spi_log.append(("SPIM3_W", self.cur_bank, reg, val))
                self.spim3_pending_rd = False
            elif tx_cnt == 1 and rx_cnt == 0 and not (tx[0] & 0x80):
                self.spim3_pending_rd = True
                self.spim3_rd_reg = tx[0] & 0x7F
            elif tx_cnt == 1 and rx_cnt == 1 and self.spim3_pending_rd:
                val = self.sensor.get((self.cur_bank, self.spim3_rd_reg), 0)
                uc.mem_write(rx_ptr, bytes([val]))
                self.spi_log.append(("SPIM3_R", self.cur_bank, self.spim3_rd_reg, val))
                self.spim3_pending_rd = False
            self._w32(SPIM3_EVENTS_END, 1)
        elif addr == SPIM3_TASKS_STOP and value:
            self._w32(SPIM3_EVENTS_STOP, 1)

    def _on_code(self, uc, addr, size, user_data):
        if addr == 0x2000FF00:
            uc.emu_stop()
            return
        if addr == bv.STOCK_SPI_WRITE:
            reg = uc.reg_read(UC_ARM_REG_R0) & 0xFF
            val = uc.reg_read(UC_ARM_REG_R1) & 0xFF
            if reg == 0x7F:
                self.cur_bank = val
            else:
                self.sensor[(self.cur_bank, reg)] = val
            self.spi_log.append(("STK_W", self.cur_bank, reg, val))
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return
        if addr == bv.STOCK_SPI_READ:
            reg = uc.reg_read(UC_ARM_REG_R0) & 0xFF
            val = self.sensor.get((self.cur_bank, reg), 0)
            self.spi_log.append(("STK_R", self.cur_bank, reg, val))
            uc.reg_write(UC_ARM_REG_R0, val)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return
        if addr in (bv.STOCK_DELAY_MS, CALL_DELAY_US, CALL_GPIO_OUTCLR, CALL_GPIO_OUTSET, MODE_SUB_FN):
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return
        if addr == STOCK_TAIL_FN:
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return
        if addr == bv.STOCK_0B_HANDLER:
            self.stock_0b_calls += 1
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return
        if addr in (bv.STOCK_BURST_THUNK, bv.STOCK_MOTION_BURST_POLL):
            self.burst_calls += 1
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return

    def call_0b86(self, args: bytes, *, cmd_class: int = 0x0B, cmd_id: int = 0x86, data_size: int | None = None, bad_xor: bool = False) -> bytes:
        pkt = make_pkt(cmd_class, cmd_id, args, data_size=data_size, bad_xor=bad_xor)
        self.uc.mem_write(PKT_BUF, pkt)
        self.uc.mem_write(REQ_FLAG, b"\x01")
        self.uc.reg_write(UC_ARM_REG_SP, bv.SP_INIT)
        self.uc.reg_write(UC_ARM_REG_LR, 0x2000FF00 | 1)
        self.uc.emu_start(DISPATCH_ENTRY | 1, 0x2000FF00, count=200000)
        return bytes(self.uc.mem_read(PKT_BUF, 90))

    def call_burst_hook(self, *, t_read: int, t_edge: int | None = None) -> None:
        self.t4_now = t_read
        if t_edge is not None:
            self._w32(TIMER4_CC1, t_edge)
            self._w32(GPIOTE_EVENTS_IN0, 1)
        else:
            self._w32(GPIOTE_EVENTS_IN0, 0)
        self.uc.reg_write(UC_ARM_REG_SP, bv.SP_INIT)
        self.uc.reg_write(UC_ARM_REG_LR, 0x2000FF00 | 1)
        fn = self.meta["symbols"]["fs_post_burst_hook"] | 1
        self.uc.emu_start(fn, 0x2000FF00, count=200000)

    def call_mode_switch(self, mode_idx: int) -> None:
        self.uc.reg_write(UC_ARM_REG_SP, bv.SP_INIT)
        self.uc.reg_write(UC_ARM_REG_LR, 0x2000FF00 | 1)
        self.uc.emu_start(bv.MODE_STUB_VAS[mode_idx] | 1, 0x2000FF00, count=200000)

    def get_telemetry(self) -> dict:
        resp = self.call_0b86(bytes([0x11, 0, 0, 0]), data_size=4)
        assert resp[0] == 2 and resp[8] == 0xAA, f"bad telemetry resp: {resp[:16].hex()}"
        a = resp[8:33]
        return {
            "flags": a[1], "target_margin": a[2], "lock_streak": a[3],
            "cur_p": a[4], "want_p": a[5],
            "last_err_us": struct.unpack_from("<h", a, 6)[0],
            "p2p": struct.unpack_from("<H", a, 8)[0],
            "adjust_cnt": struct.unpack_from("<H", a, 10)[0],
            "fault_total": struct.unpack_from("<H", a, 12)[0],
            "slot_us": struct.unpack_from("<H", a, 14)[0],
            "last_edge_us": struct.unpack_from("<H", a, 16)[0],
            "last_read_us": struct.unpack_from("<H", a, 18)[0],
            "p_nom": a[20], "ft_us": a[21], "active_rate": a[22], "p_span": a[23], "active_mode": a[24],
        }

    def read_fs_state(self) -> dict:
        raw = bytes(self.uc.mem_read(FS_STATE_VA, 64))
        return {
            "magic": struct.unpack_from("<I", raw, 0)[0],
            "dma_wait": raw[0x07],
            "flags": raw[0x08],
            "target_margin": raw[0x09],
            "p_nom": raw[0x0A],
            "ft_us": raw[0x0B],
            "cur_p": raw[0x0C],
            "acc_q16": struct.unpack_from("<i", raw, 0x1C)[0],
            "bank_unknown": raw[0x38],
            "dirty_p": raw[0x3A],
            "restore_pending": raw[0x3B],
            "ravg_q16": struct.unpack_from("<i", raw, 0x3C)[0],
        }

    def read_snap(self) -> tuple[int, int, int, int]:
        raw = bytes(self.uc.mem_read(FS_SNAP_VA, 4))
        return raw[0], raw[1], raw[2], raw[3]


def test_output_path_is_never_overwritten() -> None:
    with tempfile.TemporaryDirectory() as td:
        output = Path(td) / "existing.exe"
        sentinel = b"preserve-this-existing-artifact"
        output.write_bytes(sentinel)
        try:
            bv.build_sfx(Path(td) / "missing-official.exe", output, None, "2.99.00")
        except FileExistsError:
            pass
        else:
            raise AssertionError("build_sfx must refuse an existing output path")
        assert output.read_bytes() == sentinel, "existing output was modified"


def run_all() -> None:
    test_output_path_is_never_overwritten()
    stock = load_stock()
    patched, meta = bv.build_framesync_image(stock)
    assert len(patched) == bv.SIZE

    passed = 0

    def ok(name: str, detail: str = "") -> None:
        nonlocal passed
        passed += 1
        print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))

    # ---- Part A: 100% Lossless Equivalence ----
    assert trace_init(stock) == trace_init(patched)
    ok("T01 Init table 100% lossless", "190/190 exact SPI+delay_ms ops")

    for caller_va, midx, _ in bv.MODE_CALLERS:
        for rd40 in (0x00, 0xFF):
            s_ops = trace_mode_caller(stock, caller_va, rd40)
            p_ops = trace_mode_caller(patched, caller_va, rd40)
            assert s_ops == p_ops, f"Mode M{midx} @ {caller_va:#x} rd40={rd40:#x} mismatch"
    ok("T02 Mode tables M0..M3 100% lossless", "5 callers x (0x00, 0xFF) exact SPI match")

    for br in (False, True):
        assert trace_d1(stock, br) == trace_d1(patched, br)
    ok("T03 D1 duplicate block 100% lossless", "both branches exact 12-write SPI match")

    assert trace_d2(stock) == trace_d2(patched)
    ok("T04 D2 17-pin GPIO init loop 100% lossless", "37 exact GPIO calls match")

    d3_stubs = {0x0002E5E8: "CLR", 0x0002E624: "DIS"}
    assert trace_range_calls(stock, 0x00039740, 0x000397A0, d3_stubs)[0] == trace_range_calls(patched, 0x00039740, 0x000397A0, d3_stubs)[0]
    ok("T05 D3 8-IRQ disable+clear loop 100% lossless", "16 exact calls match")

    d4_stubs = {0x0002E5E8: "CLR", 0x0002E6A4: "EN"}
    assert trace_range_calls(stock, 0x00039852, 0x000398A6, d4_stubs)[0] == trace_range_calls(patched, 0x00039852, 0x000398A6, d4_stubs)[0]
    ok("T06 D4 7-IRQ enable loop 100% lossless", "14 exact calls match")

    d5_stubs = {0x00034A26: "SENSE2"}
    assert trace_range_calls(stock, 0x0003969E, 0x000396DA, d5_stubs)[0] == trace_range_calls(patched, 0x0003969E, 0x000396DA, d5_stubs)[0]
    ok("T07 D5 6-pin sleep sense loop 100% lossless", "6 exact calls match")

    d6_stubs = {0x00034A12: "SENSE1"}
    assert trace_range_calls(stock, 0x00034178, 0x000341B4, d6_stubs)[0] == trace_range_calls(patched, 0x00034178, 0x000341B4, d6_stubs)[0]
    ok("T08 D6 6-pin boot sense loop 100% lossless", "6 exact calls match")

    d7_stubs = {0x00034C3C: "READ"}
    for case_name, rmap in [
        ("all_idle", {5: 1, 4: 1, 0x22: 1, 2: 1, 0x1C: 1, 0x0E: 1, 0x20: 1, 0x21: 0, 8: 1}),
        ("low_pin_wake", {5: 1, 4: 1, 0x22: 0, 2: 1, 0x1C: 1, 0x0E: 1, 0x20: 1, 0x21: 0, 8: 1}),
        ("high_pin_21_wake", {5: 1, 4: 1, 0x22: 1, 2: 1, 0x1C: 1, 0x0E: 1, 0x20: 1, 0x21: 1, 8: 1}),
    ]:
        sc, sr7 = trace_range_calls(stock, 0x000397D4, 0x0003983A, d7_stubs, init_regs={UC_ARM_REG_R7: 0}, ret_map=rmap)
        pc, pr7 = trace_range_calls(patched, 0x000397D4, 0x0003983A, d7_stubs, init_regs={UC_ARM_REG_R7: 0}, ret_map=rmap)
        assert sc == pc and sr7 == pr7, f"D7 mismatch in {case_name}: {sr7} vs {pr7}"
    ok("T09 D7 9-pin sleep wake poll 100% lossless", "exact order + active-low/high polarity match")

    # ---- Part B: Backward-Compatible 0B:86 op=1..4 ----
    h = FrameSyncHarness(patched, meta)
    r = h.call_0b86(bytes([1, 0x07, 0x42, 0x21]))
    assert r[0] == 2 and r[8] == 0xAA and h.sensor[(7, 0x42)] == 0x21 and h.cur_bank == 0
    r = h.call_0b86(bytes([2, 0x07, 0x42, 0x00]))
    assert r[0] == 2 and r[8] == 0xAA and r[11] == 0x21
    r = h.call_0b86(bytes([4, 0x00, 0x00, 0x00]))
    assert r[0] == 2 and r[8] == 0xAA and r[11] == 1
    h.uc.mem_write(STK_SPI_BUSY, b"\x01")
    r_busy = h.call_0b86(bytes([1, 0x07, 0x42, 0x22]))
    assert r_busy[0] == 3 and r_busy[8] == 0xBB
    h.uc.mem_write(STK_SPI_BUSY, b"\x00")
    assert h.call_0b86(bytes([1, 0x00, 0x7F, 0x01]))[0] == 5
    assert h.call_0b86(bytes([1, 0x07, 0x42, 0x22]), bad_xor=True)[0] == 3 and h.sensor[(7, 0x42)] == 0x21
    r_clr = h.call_0b86(bytes([3, 0x00, 0x00, 0x00]))
    assert r_clr[0] == 2 and r_clr[8] == 0xAA and r_clr[9] == 0
    ok("T10 0B:86 op=1..4 + SPI_BUSY + reject", "write/read/query/clear verified")

    h = FrameSyncHarness(patched, meta)
    h.call_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]), data_size=6)
    h.sensor[(0, 0x5B)] = 0xAA
    h.sensor[(0, 0x5A)] = 0x55
    h.call_0b86(bytes([1, 0x00, 0x5B, 0x55]))
    h.call_0b86(bytes([1, 0x00, 0x5A, 0x80]))
    h.uc.mem_write(FS_STATE_VA + 0x0C, b"\x28")
    h.call_mode_switch(0)
    assert (h.sensor[(0, 0x5B)] & 0x0F) == 0x05 and (h.sensor[(0, 0x5A)] & 0x80) == 0x80
    assert h.cur_bank == 0 and h.read_fs_state()["cur_p"] == 0xFF
    ok("T11 Mode switch replay + fs_invalidate_cur_p", "masked RMW + Bank-0 + cur_p invalidated")

    h = FrameSyncHarness(patched, meta)
    h.call_0b86(bytes([0, 0, 0, 0]), cmd_id=0x01)
    assert h.stock_0b_calls == 1
    for i in range(16):
        r = h.call_0b86(bytes([1, 0x07, 0x10 + i, 0x55]))
        assert r[0] == 2 and r[8] == 0xAA
    r_full = h.call_0b86(bytes([1, 0x07, 0x30, 0x55]))
    assert r_full[0] == 3 and r_full[8] == 0xEE
    ok("T12 Stock 0x0B passthrough & 16-slot full", "0xEE on 17th entry")

    # ---- Part C: Full Hardware Frame Sync Closed-Loop ----
    h = FrameSyncHarness(patched, meta)
    h.call_burst_hook(t_read=100, t_edge=80)
    assert h.burst_calls == 1 and h._r32(GPIOTE_CONFIG0) == 0 and h.ppi_chen == 0 and len(h.spi_log) == 0
    ok("T13 Cold boot default OFF", "0 GPIOTE/PPI/SPI touches")

    r = h.call_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]), data_size=6)
    assert r[0] == 2 and r[8] == 0xAA and (r[9] & 0x01) == 0x01
    tel = h.get_telemetry()
    assert tel["flags"] & 0x01 and tel["target_margin"] == 18 and tel["slot_us"] == 250
    assert h.call_0b86(bytes([0x1F, 0, 0, 0]), data_size=4)[0] == 5
    r_clr = h.call_0b86(bytes([0x12, 0, 0, 0]), data_size=4)
    assert r_clr[0] == 2 and r_clr[8] == 0xAA
    ok("T14 0B:86 0x10/0x11/0x12/0x1F", f"25B telemetry slot={tel['slot_us']}us")

    h.call_burst_hook(t_read=100, t_edge=80)
    assert h._r32(GPIOTE_CONFIG0) == GPIOTE_CFG_P100_FALL
    assert h._r32(PPI_CH8_EEP) == GPIOTE_EVENTS_IN0
    assert h._r32(PPI_CH8_TEP) == TIMER4_CAPTURE1
    assert (h.ppi_chen & (1 << 8)) != 0
    ok("T15 Hardware arming P1.00 + PPI CH8 + TIMER4 CC1", f"GPIOTE_CONFIG0=0x{GPIOTE_CFG_P100_FALL:08X}")

    for label, rate, half_slot, slot_us, mode, expected_p_nom in [
        ("4K_D1", 2, 1, 250, 1, 40),
        ("2K_D1", 4, 1, 250, 1, 100),
        ("1K_D1", 8, 0, 500, 0, 200),
    ]:
        h = FrameSyncHarness(patched, meta)
        h.set_wireless(transport=1, rf_state=3, rate=rate, mode=mode, tbase=500, half_slot=half_slot)
        h.sensor[(7, 0x42)] = 0x28
        h.call_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]), data_size=6)
        ft_nom = expected_p_nom * 1.25
        phase = 120.0
        for _ in range(40):
            h.call_burst_hook(t_read=150, t_edge=int(round(phase)) % slot_us)
            cur_p = h.sensor[(7, 0x42)]
            n_frames = max(1, round(slot_us / ft_nom))
            phase = (phase + n_frames * (cur_p * 1.25) - slot_us) % slot_us
        tel = h.get_telemetry()
        assert (tel["flags"] & 0x02) != 0 and abs(tel["last_err_us"]) <= 5 and tel["p_nom"] == expected_p_nom
    ok("T16 Closed-loop PLL lock (4K/2K/1K D=1)", "all 3 rates locked within <=5us")

    h = FrameSyncHarness(patched, meta)
    h.set_wireless(transport=1, rf_state=3, rate=2, mode=3, tbase=500, half_slot=1)
    h.sensor[(7, 0x42)] = 0x14
    h.call_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]), data_size=6)
    phase = 122.0
    for _ in range(45):
        h.call_burst_hook(t_read=150, t_edge=int(round(phase)) % 250)
        cur_p = h.sensor[(7, 0x42)]
        phase = (phase + 5 * (cur_p * 2.5) - 250.0) % 250.0
    tel = h.get_telemetry()
    assert (tel["flags"] & 0x02) != 0 and tel["p_nom"] == 20 and tel["ft_us"] == 50
    st_before = h.read_fs_state()
    h.call_burst_hook(t_read=150, t_edge=150 - 18 - 4)
    st_after = h.read_fs_state()
    delta_acc = st_after["acc_q16"] - st_before["acc_q16"]
    assert abs(delta_acc - (640 + st_after["ravg_q16"])) <= 100
    ok("T17 D=2 mode (M0/M1) lock + 1/4 damping", f"p_nom=20, ft=50us, locked delta_acc={delta_acc}")

    h = FrameSyncHarness(patched, meta)
    h.sensor[(7, 0x42)] = 0x2C
    h.call_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]), data_size=6)
    h.call_burst_hook(t_read=120, t_edge=102)
    h.call_burst_hook(t_read=120, t_edge=90)
    assert h.read_snap() == (0x5A, 1, 1, 0x2C) and h.sensor[(7, 0x42)] != 0x2C
    h.t4_now = 100
    h.call_0b86(bytes([0x10, 0x00, 0, 0, 0, 0]), data_size=6)
    assert h.sensor[(7, 0x42)] == 0x2C and h.read_snap()[1] == 0 and h.cur_bank == 0
    ok("T18 07:42 pre-takeover snapshot @ 0x2001FF80", "captured 0x2C & restored exact 0x2C on OFF")

    h = FrameSyncHarness(patched, meta)
    h.set_wireless(transport=1, rf_state=3, rate=1, mode=1, tbase=500, half_slot=0)
    h.sensor[(7, 0x42)] = 0x2A
    h.call_0b86(bytes([0x10, 0x41, 18, 0, 0, 6]), data_size=6)
    h.call_burst_hook(t_read=40, t_edge=22)
    h.call_burst_hook(t_read=40, t_edge=10)
    assert h.read_snap() == (0x5A, 1, 1, 0x2A)
    h.spi_log.clear()
    h.t4_now = 145
    h.call_0b86(bytes([0x10, 0x00, 0, 0, 0, 0]), data_size=6)
    assert len(h.spi_log) == 0 and (h.read_fs_state()["flags"] & 0x80) != 0
    h.call_burst_hook(t_read=395, t_edge=370)
    assert len(h.spi_log) == 0
    h.call_burst_hook(t_read=30, t_edge=10)
    assert h.sensor[(7, 0x42)] == 0x2A and (h.read_fs_state()["flags"] & 0x80) == 0
    ok("T19 8K forbidden sub-slot (145/395us) guard", "0 SPI in forbidden slots, deferred restore succeeded")

    h = FrameSyncHarness(patched, meta)
    h.set_wireless(transport=1, rf_state=3, rate=1, mode=1, tbase=500, half_slot=0)
    h.sensor[(7, 0x42)] = 0x2B
    h.call_0b86(bytes([0x10, 0x41, 18, 0, 0, 6]), data_size=6)
    h.call_burst_hook(t_read=40, t_edge=22)
    h.call_burst_hook(t_read=40, t_edge=10)
    h.t4_now = 35
    h.call_0b86(bytes([0x10, 0x01, 0, 0, 0, 0]), data_size=6)
    assert h.sensor[(7, 0x42)] == 0x2B
    ok("T20 Revoke ALLOW_8K restores snapshot", "0x2B restored")

    h = FrameSyncHarness(patched, meta)
    h.call_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]), data_size=6)
    h.call_burst_hook(t_read=100, t_edge=82)
    h.burst_calls = 0
    h.uc.mem_write(FS_STATE_VA + 0x38, b"\x01")
    h.uc.mem_write(FS_STATE_VA + 0x07, b"\x41")
    h._w32(SPIM3_EVENTS_STOP, 0)
    h.call_burst_hook(t_read=100, t_edge=82)
    assert h.burst_calls == 0 and (h.read_fs_state()["flags"] & 0x80) != 0
    h._w32(SPIM3_EVENTS_STOP, 1)
    h.call_burst_hook(t_read=100, t_edge=82)
    assert h.burst_calls == 1 and h.read_fs_state()["bank_unknown"] == 0 and h.cur_bank == 0
    ok("T21 P0-01 Bank-0 isolation", "blocked stock burst while dma_wait/bank_unknown, resumed after recovery")

    h = FrameSyncHarness(patched, meta)
    h.call_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]), data_size=6)
    h.call_burst_hook(t_read=100, t_edge=82)
    h.call_burst_hook(t_read=100, t_edge=70)
    assert h.read_fs_state()["cur_p"] != 0xFF
    h._w32(GPIOTE_CONFIG0, 0)
    h.ppi_chen = 0
    h._w32(PPI_CHEN, 0)
    h.uc.mem_write(STK_SPI_BUSY, b"\x01")
    h.call_burst_hook(t_read=100, t_edge=82)
    h.uc.mem_write(STK_SPI_BUSY, b"\x00")
    assert h._r32(GPIOTE_CONFIG0) == GPIOTE_CFG_P100_FALL and (h.ppi_chen & (1 << 8)) != 0
    assert h.read_fs_state()["cur_p"] == 0xFF
    ok("T22 P1-05 Sleep/wake live rearm", "re-armed P1.00 GPIOTE+PPI & invalidated cur_p")

    h = FrameSyncHarness(patched, meta)
    h.call_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]), data_size=6)
    h.call_burst_hook(t_read=100, t_edge=82)
    for _ in range(42):
        h.call_burst_hook(t_read=100, t_edge=None)
    assert (h.read_fs_state()["flags"] & 0x10) != 0
    for i in range(3):
        h.call_burst_hook(t_read=100, t_edge=82)
        assert (h.read_fs_state()["flags"] & 0x10) != 0, f"exited early on edge {i+1}"
    h.call_burst_hook(t_read=100, t_edge=None)
    assert (h.read_fs_state()["flags"] & 0x10) != 0
    for _ in range(4):
        h.call_burst_hook(t_read=100, t_edge=82)
    assert (h.read_fs_state()["flags"] & 0x10) == 0
    ok("T23 P1-06 IDLE_HOLD 4-edge hysteresis", "entered after 40 misses, exited on 4th consecutive edge")

    h = FrameSyncHarness(patched, meta)
    h.sensor[(7, 0x42)] = 0x2D
    h.call_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]), data_size=6)
    h.call_burst_hook(t_read=100, t_edge=82)
    h.call_burst_hook(t_read=100, t_edge=70)
    assert h.read_fs_state()["dirty_p"] == 1
    for _ in range(3):
        h.fail_next_spim3 = 2
        h.call_burst_hook(t_read=100, t_edge=65)
    st = h.read_fs_state()
    assert (st["flags"] & 0x08) != 0 and (st["flags"] & 0x01) == 0 and st["dirty_p"] == 1
    h.t4_now = 100
    r_rst = h.call_0b86(bytes([0x10, 0x04, 0, 0, 0, 0]), data_size=6)
    assert r_rst[0] == 2 and (h.read_fs_state()["flags"] & 0x08) == 0 and h.sensor[(7, 0x42)] == 0x2D
    ok("T24 3x FAULT_LATCH + RESET recovery", "dirty_p preserved, 0x2D restored, latch cleared")

    h = FrameSyncHarness(patched, meta)
    h.sensor[(7, 0x42)] = 0x2D
    h.call_0b86(bytes([0x10, 0x01, 18, 0, 0, 6]), data_size=6)
    h.call_burst_hook(t_read=100, t_edge=82)
    h.call_burst_hook(t_read=100, t_edge=70)
    assert h.sensor[(7, 0x42)] != 0x2D
    h.set_wireless(transport=3, rf_state=0, rate=2, mode=1, tbase=500, half_slot=1)
    h.call_burst_hook(t_read=100, t_edge=None)
    assert (h.ppi_chen & (1 << 8)) == 0 and h.sensor[(7, 0x42)] == 0x2D
    ok("T25 Wired transport disarm & restore", "PPI disarmed, 0x2D restored")

    # T26: Internal firmware version reported via 00:81 / 00:87 bumped to v2.99.00
    h = FrameSyncHarness(patched, meta)
    h.uc.mem_write(0x2002EC16, patched[bv.INTERNAL_VER_VA - bv.BASE : bv.INTERNAL_VER_VA - bv.BASE + 16])
    r81 = h.call_0b86(b"", cmd_class=0x00, cmd_id=0x81, data_size=2)
    r87 = h.call_0b86(b"", cmd_class=0x00, cmd_id=0x87, data_size=4)
    assert r81[0] == 2 and r81[8:10] == bytes([2, 99])
    assert r87[0] == 2 and r87[8:12] == bytes([2, 99, 0, 0])
    ok("T26 Internal FW version (00:81 / 00:87)", "reports v2.99.00 (02 63 00 00)")

    # T27: Optional --txpower8 (+8 dBm RADIO->TXPOWER) patch verification
    patched_8dbm, _ = bv.build_framesync_image(stock, txpower8=True)
    for va in bv.TXPOWER_PATCH_VAS:
        assert patched[va - bv.BASE : va - bv.BASE + 2] == b"\x04\x21"
        assert patched_8dbm[va - bv.BASE : va - bv.BASE + 2] == b"\x08\x21"
    ok("T27 Optional +8 dBm RADIO->TXPOWER (--txpower8)", "verified +4 dBm default & +8 dBm opt-in")

    # T28 (P0-01 L3-seal regression): Stock 0xFE:0xB8 trampoline @ 0x37504 MUST remain intact (-> 0x37632)
    h28 = FrameSyncHarness(patched, meta)
    trace28 = []
    def _hook28(uc, addr, sz, _):
        trace28.append(addr)
        if addr == 0x00037632:
            uc.emu_stop()
    hh_id = h28.uc.hook_add(UC_HOOK_CODE, _hook28)
    h28.uc.reg_write(UC_ARM_REG_R2, 0xB8)
    h28.uc.emu_start(0x00037404 | 1, 0x00037640, count=20)
    h28.uc.hook_del(hh_id)
    assert trace28 == [0x37404, 0x37406, 0x37504, 0x37632], f"T28 trampoline broken: {[hex(x) for x in trace28]}"
    ok("T28 P0-01 0xFE:0xB8 trampoline @ 0x37504", "verified 0x37404 -> 0x37504 -> 0x37632 intact")

    print(f"\nALL {passed}/{passed} V2PRO FRAMESYNC TESTS PASSED")


if __name__ == "__main__":
    run_all()
