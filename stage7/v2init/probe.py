"""Execute two unmodified V2 ARM initialization fragments on the same emulated CPU.
No USB, device writes, updater execution, or changes to a firmware file.
"""
import sys
from functools import lru_cache
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'stage3'), str(ROOT)]
from channel import PIN, SITES
from fullv2 import V2
from lifecycle.check_lifecycle import Image, unpack_v2, MD
from tables import digest, require, ENTRIES
from verify import find
from v2.engine import load
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_PC as PC, UC_ARM_REG_LR as LR,
        UC_ARM_REG_R2 as R2, UC_ARM_REG_R4 as R4, UC_ARM_REG_SP as SP)

BASE = 0x26000
FLAG, DATA = 0x2000311D, 0x20003120
INIT, COND = 0x2C858, 0x38FA4

@lru_cache(maxsize=1)
def stock():
    return load(find('VIPER_V2_STOCK','ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe'))

@lru_cache(maxsize=1)
def builtin():
    """Recover the six-byte built-in profile; verify that the flag is OFF."""
    m=Image(BASE,stock())
    require([m.word(0x2B9F4+i) for i in (0,4,8,12)]==
            [0x2BBD0,0x20020000,0xF40C,0x26B48],'startup copy')
    m.op(0x2D446,'movw','r2, #0x105')
    src=m.literal(0x2D44E)
    require(src==0x2002EC87 and m.literal(0x2D450)==0x20003660,'embedded block')
    m.branch(0x2D452,'bl',0x2BC02)
    m.op(0x2D456,'movs','r0, #0')
    m.branch(0x2D458,'bl',0x2EE58)
    require(m.literal(0x2EE5A)==0x20003660 and m.literal(0x2EE90)==FLAG,'profile addresses')
    m.op(0x2EE5E,'movs','r2, #0xe5')
    m.op(0x2EE60,'ldrb','r1, [r5, #3]')
    m.op(0x2EE92,'ldrb.w','r0, [r4, #0x7b]')
    m.op(0x2EE96,'strb','r0, [r1]')
    require([m.literal(a) for a in (0x2EE98,0x2EEA6,0x2EEB4)]==
            [DATA,DATA+2,DATA+4],'profile destinations')
    require(0<=src-0x20020000<=0xF40C-0x105,'ROM template bounds')
    blob=m.take(0x2BBD0+(src-0x20020000),0x105)
    require(blob[3]==0 and blob[0x7B]==0,'embedded route must be disabled')
    values=blob[0x7C:0x82]
    require(values==bytes.fromhex('28 01 9C 01 4F 05'),'embedded values changed')
    return values

@lru_cache(maxsize=1)
def static():
    raw = stock()
    m = Image(BASE, raw)
    m.branch(0x38F48,'bl',INIT)
    m.branch(0x38FAA,'bl',0x39100)
    m.branch(0x395F2,'bl',0x39100)
    m.branch(0x38FD6,'bl',0x2DC84)
    m.branch(0x38FEA,'bl',0x393C4)
    require(m.literal(0x38FA4)==FLAG and m.literal(0x39124)==DATA+2,'RAM source')
    m.op(0x3912E,'ldrb','r1, [r4, #1]')
    m.op(0x39130,'movs','r0, #0x7a')
    m.branch(0x39132,'bl',0x393C4)
    d,n = unpack_v2(raw[0x2BA1C-BASE:],0x584)
    require(n==0x1B2 and d[0x11D]==0 and d[0x120:0x126]==bytes(6),'reset control')
    calls=[]
    r0=r1=None
    page=0
    for a,size,op,args in MD.disasm_lite(m.take(INIT,0x2CE4C-INIT),INIT):
        if op=='movs':
            reg,imm=args.split(', #')
            if reg=='r0': r0=int(imm,0)
            elif reg=='r1': r1=int(imm,0)
            else: raise ValueError('register')
        elif (op,args)==('mov','r0, r1'):
            r0=r1
        elif op in ('bl','b.w') and args=='#0x393c4':
            require(r0 is not None and r1 is not None,'missing arguments')
            calls.append((a,page,r0,r1))
            if r0==127: page=r1
            r0=r1=None
        elif a==0x2C8A4 and args=='#0x347f0':
            r0=r1=None
        else:
            require(op in ('push','pop.w'),'unhandled '+hex(a))
    require(page==0 and calls[-1][0]==0x2CE48,'init end')
    require([(a,v) for a,p,r,v in calls if (p,r)==(7,81)]==[(0x2C88E,22)],'07:51')
    require([(a,v) for a,p,r,v in calls if (p,r)==(7,64)]==[(0x2C866,65),(0x2CE1C,64)],'07:40')
    require(not any(p==0 and r in (67,107,122) for _,p,r,v in calls),'default alias changed')
    return tuple(('write',p,r,v) for _,p,r,v in calls)

def prime(b, *, table=None):
    """Run before mode selection; table=6 bytes forces optional branch, not a stock default.
    This uses actual init writes and branch body; intervening scheduling is not emulated.
    """
    require(isinstance(b,V2) and b.page==0 and not b.pending,'fresh V2 at page zero required')
    require(table is None or type(table) is bytes and len(table)==6,'expected six bytes')
    expected=static()
    for start,end in ((INIT,0x2CE4C),(0x38F88,0x39024),(0x39100,0x39158)):
        require(b.u.mem_read(start,end-start)==stock()[start-BASE:end-BASE],'stock fragment drift')
    def delay(u,addr,size,ctx):
        u.reg_write(PC,u.reg_read(LR))
    def stop(u,addr,size,ctx):
        u.reg_write(PC,b.stop|1)
    hook=b.u.hook_add(UC_HOOK_CODE,delay,begin=0x347F0,end=0x347F0)
    try:
        b.call(0,direct=INIT)
        require(tuple(b.trace)==expected and b.page==0,'init trace mismatch')
    finally:
        b.u.hook_del(hook)
    # Replay the three unconditional zero writes immediately before COND.
    for reg in (0x22,0x55,0x40):
        b.call(reg,0,direct=b.wr)
        require(b.trace==[('write',0,reg,0)],'branch setup')
    b.byte(FLAG,int(table is not None))
    if table is not None: b.u.mem_write(DATA,table)
    hook=b.u.hook_add(UC_HOOK_CODE,stop,begin=0x38FAE,end=0x38FAE)
    try:
        b.call(0,direct=COND)
        trace=[('read',0,64,0),('write',0,64,128 if table is None else 0)]
        if table is not None: trace.extend(('write',0,119+i,x) for i,x in enumerate(table))
        require(b.trace==trace and b.page==0,'branch trace mismatch')
    finally:
        b.u.hook_del(hook)
    return {'init_writes':len(expected),'07:51':22,'07:40':64,
            '00:7A':None if table is None else table[3]}

def verify_loader_and_other_call(b,initial_page):
    """Run only on a fresh disposable board. Explicit synthetic entry-page conditions."""
    m=Image(BASE,stock())
    require(m.literal(0x2C048)==0x200030DD,'other route gate')
    m.op(0x2C04C,'cmp','r0, #1')
    m.branch(0x2C04E,'bne',0x2C064)
    m.branch(0x2C060,'bl',0x395D0)
    values=builtin()
    arm=b.u
    # Startup copy subset: embedded 0x105-byte record in its RAM location.
    arm.mem_map(0x2002E000,4096,UC_PROT_READ|UC_PROT_WRITE)
    arm.mem_write(0x2002EC87,m.take(0x3A857,0x105))
    # Run from just after MOVW R2,0x105 and the unrelated saved-word restoration.
    def begin(u,addr,size,ctx): u.reg_write(R2,0x105)
    def end(u,addr,size,ctx): u.reg_write(PC,b.stop|1)
    hooks=[arm.hook_add(UC_HOOK_CODE,f,begin=a,end=a) for a,f in
           [(0x2D44E,begin),(0x2D45C,end)]]
    try:
        b.call(0,direct=0x2D44E)
        require(b.peek(FLAG)==0 and arm.mem_read(DATA,6)==values,'template copy')
    finally:
        for hook in hooks: arm.hook_del(hook)
    prime(b)
    require((0,122) not in b.data,'disabled template unexpectedly wrote 00:7A')
    # Branch to 395D0 is conditional. Force the helper path but do not force page 0.
    require(m.literal(0x3A6E4)==0x40010600,'watchdog model')
    arm.mem_map(0x40010000,4096,UC_PROT_READ|UC_PROT_WRITE)
    b.call(127,initial_page,direct=b.wr)
    def cut(u,addr,size,ctx):
        # End after BL 39100. Undo the saved-register frame from PUSH at 395D0.
        sp=u.reg_read(SP)
        for i in range(7):
            u.reg_write(R4+i,int.from_bytes(u.mem_read(sp+8+4*i,4),'little'))
        u.reg_write(SP,sp+40)
        u.reg_write(PC,b.stop|1)
    hook=arm.hook_add(UC_HOOK_CODE,cut,begin=0x395F6,end=0x395F6)
    try:
        b.call(0,direct=0x395D0)
    finally:
        arm.hook_del(hook)
    require(not any(r==127 for _,p,r,v in b.trace),'unexpected page selection')
    require(b.page==initial_page and b.data[initial_page,122]==1 and
            b.data.get((0,122))==(1 if initial_page==0 else None),'wrong page inference')
    return {'entry_page':initial_page,'written_page':b.page,'00:7A':b.data.get((0,122))}

def check():
    import json
    images={'stock':stock()}
    for v in ('result','tuned'):
        data=(ROOT/'stage3/images'/f'v2-{v}.offline.bin').read_bytes()
        require(digest(data)==PIN['v2',v],'image drift')
        images[v]=data
    parts=[{'address':hex(x)} for x in SITES['v2'][:2]]
    report={}
    for v,data in images.items():
        rows=[]
        for val in (None,0,2,3,79):
            b=V2(data,parts)
            table=bytes([98,99,100,val,102,103]) if val is not None else None
            info=prime(b,table=table)
            require(b.data.get((0,122))==val,'default value was invented')
            for mode,entry in enumerate(ENTRIES['v2']):
                b.call(0,direct=entry)
                require(b.page==0 and b.data[7,81]==22 and b.data[0,81]==0,'07 anchor drift')
                require(b.data[7,64]==64 and b.data[0,64]!=64,'07 second anchor')
                require(b.data.get((0,122))==val and b.data[6,122] in (2,3),'06 anchor drift')
                require((0,67) not in b.data and (0,107) not in b.data,'invented page zero')
                rows.append((mode,b.data[6,122],val))
        other=[verify_loader_and_other_call(V2(data,parts),page) for page in (0,7)]
        report[v]={'init_writes':info['init_writes'],'mode_trials':len(rows),
                   'profile_bytes':builtin().hex(),'other_route':other,
                   'no_00_7A':sum(x is None for _,_,x in rows),
                   'collision':sum(x==y for _,x,y in rows),
                   'distinct_00_7A':sum(y is not None and x!=y for _,x,y in rows)}
    print(json.dumps(report,indent=2))

if __name__=='__main__': check()
