"""Run only the raw table functions under Thumb emulation. Block actual bus and locks."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent/".vendor"))
from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS,
                     UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE)
from unicorn.arm_const import (UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
                               UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4, UC_ARM_REG_R12)
from tables import ENTRIES, BASE, require

def run(model, image, mode, seed, route=None):
    base = BASE[model]
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    u.mem_map(base, (len(image)+4095)&~4095, UC_PROT_READ | UC_PROT_EXEC)
    u.mem_write(base, image)
    sp = 0x20002000
    u.mem_map(sp-4096,4096,UC_PROT_READ|UC_PROT_WRITE)
    sentinel = base+0x100
    u.reg_write(UC_ARM_REG_SP,sp)
    u.reg_write(UC_ARM_REG_LR,sentinel|1)
    saved = range(UC_ARM_REG_R4,UC_ARM_REG_R12)
    for reg in saved:
        u.reg_write(reg,0x01900000+reg)
    v2 = model=="v2"
    wr,rd = (0x393C4,0x3935C) if v2 else (0xE0977F8,0xE0977A8)
    targets = [wr,rd] if v2 else [wr,rd,0xE094D84,0xE080800,0xE094E80]
    start=ENTRIES[model][mode]
    if route is not None:
        start=0x2E230 if v2 else 0xE0847C0
        x,y,memory,cache,after=route
        if v2:
            u.mem_map(0x20003000,4096,UC_PROT_READ|UC_PROT_WRITE)
        else:
            u.mem_map(0x23004000,0x4000,UC_PROT_READ|UC_PROT_WRITE)
            targets.append(0xE097728)
        for addr,val in memory.items():
            u.mem_write(addr,bytes([val]))
        u.reg_write(UC_ARM_REG_R0,x)
        u.reg_write(UC_ARM_REG_R1,y)
    log, bank, low = [], 0, sp
    def hook(cpu,addr,size,context):
        nonlocal bank,low
        stack = cpu.reg_read(UC_ARM_REG_SP)
        low = min(low,stack)
        require(not stack%8, "misaligned call")
        a,b = cpu.reg_read(UC_ARM_REG_R0),cpu.reg_read(UC_ARM_REG_R1)
        if addr==wr:
            log.append(("write",f"{bank:02X}:{a:02X}",b))
            if a==127:
                bank=b
        elif addr==rd:
            log.append(("read",f"{bank:02X}:{a:02X}",seed))
        else:
            log.append(("helper",hex(addr),0))
        # Do not let generated loops rely on caller-saved values surviving.
        for reg in [*range(UC_ARM_REG_R0,UC_ARM_REG_R4),UC_ARM_REG_R12]:
            cpu.reg_write(reg,0xAC000000+reg)
        if addr==rd:
            cpu.reg_write(UC_ARM_REG_R0,seed)
        cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
    for target in targets:
        u.hook_add(UC_HOOK_CODE,hook,begin=target,end=target)
    u.emu_start(start|1,sentinel,count=4000)
    if route is not None:
        require(u.mem_read(cache,1)[0]==after, f"wrong cached mode: {route}")
    require(u.reg_read(UC_ARM_REG_PC)==sentinel and u.reg_read(UC_ARM_REG_SP)==sp,
            "did not return with original SP")
    require(bank==0 and all(u.reg_read(r)==0x01900000+r for r in saved),
            "bank or saved register mismatch")
    return log,sp-low

def check(model,image,logs,seed):
    require(len(logs)==len(ENTRIES[model]) and all(logs), "incomplete logs")
    counts,stack = 0,0
    for m,row in enumerate(logs):
        actual,used = run(model,image,m,seed)
        expected = [(e.kind,e.key,e.value) for e in row]
        require(actual==expected,f"{model} mode {m}: ARM event sequence mismatch")
        counts += len(actual)
        stack = max(stack,used)
    return counts,stack
