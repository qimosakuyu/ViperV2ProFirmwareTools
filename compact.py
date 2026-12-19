"""Optional offline representation: compress only confirmed straight MOVS/MOVS/BL runs."""
import struct
from tables import BASE, ENTRIES, require, PIN, digest
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

def half(*words):
    return struct.pack("<" + "H"*len(words), *words)

def near_call(pc, target):
    n = target-pc-4
    require(0 < n < 0x400000 and not n%2, "unexpected BL range")
    return half(0xF000 | n >> 12, 0xF800 | (n >> 1 & 0x7ff))

def screen(model, stock, windows):
    """Linear sweep, not a proof against computed branches or aliased reads."""
    base = BASE[model]
    spans = sorted((int(w["begin"],16),int(w["stop"],16)) for w in windows)
    require(all(a<b<=c for (a,b),(c,d) in zip(spans,spans[1:])), "overlapping runs")
    def inside(x):
        return spans[0][0] <= x < spans[-1][1] and any(a<=x<b for a,b in spans)
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    md.skipdata = True
    # These 7 aligned words are themselves PC-relative data loads of SRAM
    # pointers. A blind sweep decodes their low halfwords as spurious LDRs.
    literals = set()
    if model == "dav4":
        for pc in (0xe08051c,0xe080522,0xe080594,0xe080596,0xe0805bc,0xe0807c2,0xe080802):
            h, = struct.unpack_from("<H",stock,pc-base)
            require(h&0xF800==0x4800, "literal owner")
            addr = ((pc+4)&~3)+4*(h&255)
            val, = struct.unpack_from("<I",stock,addr-base)
            require(val in (0x23004ad8,0x23004ad0,0x23004acc,0x23004998), "literal value")
            literals.add(addr)
    for i in md.disasm(stock,base):
        if inside(i.address) or i.address in literals:
            continue
        target = i.op_str.split(", ")[-1]
        if i.mnemonic.startswith(("b","cbz","cbnz")) and target.startswith("#0x"):
            require(not inside(int(target[1:],16)), f"branch into run {i.address:#x}")
        if i.mnemonic.startswith("ldr") and "[pc, #" in i.op_str and i.op_str.endswith("]"):
            dest = ((i.address+4)&~3)+int(i.op_str.split("[pc, #")[1][:-1],0)
            require(not inside(dest), f"literal into run {i.address:#x}")
    for pos in range(0,len(stock)-3,2):
        require(not inside(struct.unpack_from("<I",stock,pos)[0]), f"literal pointer {pos:#x}")

def pack(model, image, logs, stock):
    base = BASE[model]
    require(digest(stock)==PIN[model] and len(image)==len(stock), "stock/size")
    require(len(logs)==len(ENTRIES[model]) and all(logs), "missing tables")
    writer = 0x393C4 if model == "v2" else 0xE0977F8
    out, windows = bytearray(image), []
    for mode,row in enumerate(logs):
        writes = [e for e in row if e.kind == "write"]
        start = writes[0].call-4
        offset = (2 if mode<2 else 10) if model=="v2" else 14
        require(start == ENTRIES[model][mode]+offset, "unexpected prologue")
        pairs = bytearray()
        for e in writes:
            reg = int(e.key[-2:], 16)
            pos = e.call-4-base
            if (e.call != start+4*len(pairs)+4 or
                image[pos:pos+8] != bytes([e.value,33,reg,32])+near_call(e.call,writer)):
                break
            pairs.extend((reg,e.value))
        count = len(pairs)//2
        n = 86 if model=="v2" else (119,125,119,120,120,119,120,120,119,120,120,119,120,120)[mode]
        require(count==n, "unexpected run")
        end = start+count*8
        # Save two callee-saved registers, keeping AAPCS stack alignment.
        # r4 = ADR(pairs); r5 = count; (r0,r1) = (register,value).
        table = (start+24+3)&~3
        adr = (table-((start+6)&~3))//4
        code = half(0xB430, 0xA400|adr, 0x2500|count, 0x7820, 0x7861, 0x3402)
        code += near_call(start+12,writer)
        code += half(0x3D01, 0xD1F8, 0xBC30, 0xE000|((end-start-26)//2))
        body = code.ljust(table-start,b"\0")+pairs
        require(start+len(body) < end and end <= base+len(image), "no room")
        out[start-base:end-base] = body.ljust(end-start,b"\0")
        windows.append(dict(mode=mode, begin=hex(start), stop=hex(end), pairs=count,
                            data=hex(table), gap=hex(start+len(body)), spare=end-start-len(body)))
    screen(model,stock,windows)
    return bytes(out), windows
