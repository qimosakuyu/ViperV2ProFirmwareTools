"""原厂模式路由及冷启动 RAM 初始化：只读静态证据，不访问设备。"""
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_REG_PC
import verify
from v2 import engine as v2
from dav4 import engine as dav4

MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
MD.detail = True


def need(condition, message):
    if not condition:
        raise ValueError(message)


class Image:
    def __init__(self, base, data):
        self.base, self.data = base, data

    def take(self, address, count):
        offset = address - self.base
        need(0 <= offset <= len(self.data) - count, f"越界 {address:#x}+{count:#x}")
        return self.data[offset:offset + count]

    def word(self, address):
        return struct.unpack('<I', self.take(address, 4))[0]

    def ins(self, address):
        return next(MD.disasm(self.take(address, 4), address, count=1))

    def branch(self, address, mnemonic, target):
        i = self.ins(address)
        need(i.mnemonic == mnemonic and i.operands[0].type == ARM_OP_IMM
             and i.operands[0].imm == target,
             f"分支不符 {address:#x}: {i.mnemonic} {i.op_str}")

    def literal(self, address):
        i = self.ins(address)
        need(i.mnemonic in ('ldr', 'ldr.w') and len(i.operands) == 2
             and i.operands[1].type == ARM_OP_MEM
             and i.operands[1].mem.base == ARM_REG_PC,
             f"不是 PC 相对载入 {address:#x}: {i.mnemonic} {i.op_str}")
        m = i.operands[1].mem
        return self.word(((address + 4) & ~3) + m.disp)

    def op(self, address, mnemonic, operands):
        i = self.ins(address)
        need((i.mnemonic, i.op_str) == (mnemonic, operands),
             f"指令不符 {address:#x}: {i.mnemonic} {i.op_str}")


def unpack_v2(src, size):
    """逐条复现 0x2646C 压缩数据展开，不执行固件。"""
    pos, out = 0, bytearray()
    def byte():
        nonlocal pos
        need(pos < len(src), 'V2 压缩输入截断')
        result = src[pos]
        pos += 1
        return result
    while len(out) < size:
        token = byte()
        literal_count = token & 7
        if not literal_count:
            literal_count = byte()
        count = token >> 4
        if not count:
            count = byte()
        need(literal_count > 0, 'V2 非法字面量长度')
        for _ in range(literal_count - 1):
            out.append(byte())
        if token & 8:
            distance = byte()
            need(0 < distance <= len(out), 'V2 非法回引用')
            for _ in range(count + 2):
                out.append(out[-distance])
        else:
            out.extend(bytes(count))
        need(len(out) <= size, 'V2 展开超出记录范围')
    return bytes(out), pos


def bl_candidates(image, target):
    """只枚举半字对齐 BL 编码；数据也可能碰巧像指令，不覆盖间接调用。"""
    found = []
    for off in range(0, len(image.data) - 3, 2):
        a, b = struct.unpack_from('<HH', image.data, off)
        if a & 0xF800 != 0xF000 or b & 0xD000 != 0xD000:
            continue
        s, j1, j2 = (a >> 10) & 1, (b >> 13) & 1, (b >> 11) & 1
        imm = (s << 24) | ((1 ^ j1 ^ s) << 23) | ((1 ^ j2 ^ s) << 22)
        imm |= ((a & 1023) << 12) | ((b & 2047) << 1)
        signed = imm - (1 << 25) if imm & (1 << 24) else imm
        if image.base + off + 4 + signed == target:
            found.append(image.base + off)
    return found


def v2_check(raw):
    m = Image(v2.BASE, raw)
    need(m.word(0x26004) == 0x263DD, 'V2 复位向量')
    need(m.literal(0x263DC) == 0x2672D and m.literal(0x263E0) == 0x26201,
         'V2 复位分派')
    m.branch(0x26204, 'bl', 0x26448)
    need(m.literal(0x26448) == 0x2B9E4 and m.literal(0x2644A) == 0x2BA14,
         'V2 初始化记录表边界')
    m.op(0x26454, 'ldm.w', 'r4, {r0, r1, r2}')
    m.op(0x26458, 'blx', 'r3')
    records = [struct.unpack('<4I', m.take(a, 16))
               for a in range(0x2B9E4, 0x2BA14, 16)]
    need(records == [(0x2BA1C, 0x20003000, 0x584, 0x2646C),
                     (0x2BBD0, 0x20020000, 0xF40C, 0x26B48),
                     (0x2BBD0, 0x20003584, 0xBB8C, 0x26B58)],
         'V2 初始化记录不符')
    m.op(0x26B58, 'movs', 'r0, #0')
    m.op(0x26B5C, 'stm', 'r1!, {r0}')
    packed = m.take(0x2BA1C, 0x2BBD0 - 0x2BA1C)
    restored, consumed = unpack_v2(packed, 0x584)
    need(packed[consumed:] == b'\0\0', 'V2 压缩输入尾部并非两字节零填充')
    vals = [restored[a - 0x20003000] for a in (0x20003050, 0x20003051, 0x20003305)]
    need(vals == [0, 0, 0], 'V2 初始模式状态')
    for a in (0x2000362B, 0x20003766):
        need(0x20003584 <= a < 0x20003584 + 0xBB8C, 'V2 gate 不在清零段')
    m.branch(0x2EA06, 'bl', 0x2E230)
    need(bl_candidates(m, 0x2E230) == [0x2EA06], 'V2 直接 BL 候选变化')
    need(m.literal(0x2E234) == 0x20003050 and m.literal(0x2E236) == 0x200032FC,
         'V2 路由状态地址')
    m.op(0x2E23E, 'ldrb', 'r2, [r4, #9]')
    m.op(0x2E29A, 'strb', 'r5, [r4, #9]')
    m.op(0x2E2A8, 'strb', 'r6, [r4, #9]')
    for call, target in ((0x2E270, 0x2D710), (0x2E266, 0x2D9CA),
                         (0x2E2A4, 0x2DC84), (0x2E296, 0x2DF50)):
        m.branch(call, 'bl', target)
    print('V2：复位表 3 条；展开 0x584 B，输入 0x1B2 B；初始缓存、flag、link 均 0')
    print('V2：0x20003584..0x2000F10F 清零；0x2EA06 调路由，先调表后写缓存')


def dav4_check(raw):
    m = Image(dav4.RADIO_BASE, raw)
    need(m.word(0x0E06C004) == 0x0E089DB9, 'DAV4 复位向量')
    m.branch(0x0E089DE0, 'bl', 0x0E089E3C)
    m.branch(0x0E089E06, 'bl', 0x0E08A050)
    m.branch(0x0E08A070, 'bl', 0x0E094808)
    m.branch(0x0E08A074, 'bl', 0x0E09652C)
    m.branch(0x0E094812, 'bl', 0x0E094800)
    m.branch(0x0E094800, 'b.w', 0x0E097512)
    m.op(0x0E09480E, 'movs', 'r1, #0')
    start, end = m.literal(0x0E09480A), m.literal(0x0E09480C)
    need((start, end) == (0x230018C0, 0x23007828), 'DAV4 清零区')
    m.op(0x0E094810, 'subs', 'r2, r2, r0')
    m.op(0x0E097512, 'add', 'r2, r0')
    m.op(0x0E09751C, 'strb', 'r1, [r3], #1')
    for a in (0x23007818, 0x23007806, 0x2300779E, 0x2300777B, 0x23004A9F, 0x230049A3):
        need(start <= a < end, 'DAV4 路由状态不在清零区')
    need((m.literal(0x0E09652E), m.literal(0x0E096530), m.literal(0x0E096532))
         == (0x23000000, 0x230018AC, 0x0E09B9C8), 'DAV4 数据复制范围')
    m.branch(0x0E096536, 'bl', 0x0E094804)
    m.branch(0x0E094804, 'b.w', 0x0E0974C4)
    m.branch(0x0E096548, 'b.w', 0x0E096E28)
    need((m.literal(0x0E096E28), m.literal(0x0E096E2A), m.literal(0x0E096E2C))
         == (0xC898, 0x0E06C79C, 0x23020000), 'DAV4 RAM 代码复制范围')
    m.branch(0x0E077624, 'bl', 0x0E06D0F0)
    need(bl_candidates(m, 0x0E06D0F0) == [0x0E077624], 'DAV4 直接 BL 候选变化')
    need(bl_candidates(m, 0x0E0847C0) == [], 'DAV4 路由直接 BL 候选变化')
    m.branch(0x0E06D144, 'b.w', 0x0E078DDC)
    need(m.word(0x0E078DE0) == 0x0E0847C1, 'DAV4 间接路由目标')
    need(m.literal(0x0E0847C2) == 0x23007806 and m.literal(0x0E0847C8) == 0x2300777B
         and m.literal(0x0E0847DA) == 0x23007818, 'DAV4 路由状态地址')
    for call, target, store in ((0x0E0847F6, 0x0E083920, 0x0E0847FC),
                                (0x0E08480C, 0x0E0841E8, 0x0E084812),
                                (0x0E084856, 0x0E080874, 0x0E08485C),
                                (0x0E084864, 0x0E083D84, 0x0E08486A),
                                (0x0E08488A, 0x0E0815B8, 0x0E084890),
                                (0x0E0848B0, 0x0E0822FC, 0x0E0848B6),
                                (0x0E0848BE, 0x0E082BD4, 0x0E0848C4),
                                (0x0E0848CC, 0x0E081E90, 0x0E0848D2),
                                (0x0E0848E8, 0x0E083040, 0x0E0848EE),
                                (0x0E084900, 0x0E0834B0, 0x0E084906),
                                (0x0E08492A, 0x0E08114C, 0x0E084930),
                                (0x0E08493A, 0x0E082768, 0x0E084940),
                                (0x0E08494A, 0x0E081A24, 0x0E084950),
                                (0x0E08495A, 0x0E080CE0, 0x0E084960)):
        m.branch(call, 'bl', target)
        m.op(store, 'strb', 'r3, [r4]')
    print('DAV4：复位先清 0x230018C0..0x23007827，覆盖模式缓存与路由状态')
    print('DAV4：随后复制 0x18AC B 数据及 0xC898 B RAM 代码；0xE077624 经间接跳转入路由')


if __name__ == '__main__':
    v = verify.find('VIPER_V2_STOCK', 'ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe')
    d = verify.find('DAV4_STOCK', 'DeathAdderV4Pro_00BF00BE_FirmwareUpdater_v1.21.00_r1.exe')
    v2_check(v2.load(v))
    dav4_check(dav4.load(d))
    print('PASS：仅离线读取固定哈希原包；睡眠/唤醒保留与硬件行为未验证。')
