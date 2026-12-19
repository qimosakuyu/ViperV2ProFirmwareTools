"""Offline ABI harness. Only the emulated caller provides state, bus and replay trigger."""
from pathlib import Path
from emulate import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from emulate import UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE
from emulate import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0
from tables import BASE, require, digest, groups, one

CORE = {"v2":"27b566b93f5060d605d701211b589ed314d51ddcf3086a0620152759df70faaf",
        "dav4":"5ee868bb76302028752b0f705e0f3fdf7cf2e97f17b496579af6a608de7a404a"}

def place(model, image, windows):
    code = Path(__file__).with_name(model+".thumb").read_bytes()
    require(digest(code)==CORE[model],"core fingerprint")
    window = windows[0]
    addr = (int(window["gap"],16)+3)&~3
    pos = addr-BASE[model]
    require(addr+len(code)<=int(window["stop"],16) and
            image[pos:pos+len(code)]==bytes(len(code)), "core window")
    return image[:pos]+code+image[pos+len(code):],addr

class Session:
    def __init__(self, model, image, entry):
        self.keys = [k for group in groups(model).values() for k in group]
        self.entry=entry
        self.u=u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
        base=BASE[model]
        u.mem_map(base,(len(image)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC)
        u.mem_write(base,image)
        # Test-only address space; no assumption of free physical RAM.
        self.state=0x21000000
        self.sp=self.state+4096
        u.mem_map(self.state,4096,UC_PROT_READ|UC_PROT_WRITE)
        self.bus=base+0x100
        self.stop=base+0x120
        self.regs={}
        self.fault=None
        self.calls=0
        u.hook_add(UC_HOOK_CODE,self.adapter,begin=self.bus,end=self.bus)

    def adapter(self,u,pc,size,ctx):
        index=u.reg_read(UC_ARM_REG_R0)
        key=self.keys[index]
        value=u.reg_read(UC_ARM_REG_R0+1)
        require(u.reg_read(UC_ARM_REG_SP)%8==0,"bus misalignment")
        self.calls+=1
        if self.fault==("busy",index):
            result=-1
        elif value==0xFFFFFFFF:
            result=self.regs[key]
        else:
            require(value<=255,"non-byte")
            self.regs[key]=value
            result=value ^ int(self.fault==("mismatch",index))
        u.reg_write(UC_ARM_REG_R0,result & 0xFFFFFFFF)
        u.reg_write(UC_ARM_REG_PC,u.reg_read(UC_ARM_REG_LR))

    def call(self,op,key=0,val=0):
        u=self.u
        for i,value in enumerate((self.state,self.bus|1,op,key*256+val)):
            u.reg_write(UC_ARM_REG_R0+i,value)
        u.reg_write(UC_ARM_REG_SP,self.sp)
        u.reg_write(UC_ARM_REG_LR,self.stop|1)
        u.emu_start(self.entry|1,self.stop,count=3000)
        require(u.reg_read(UC_ARM_REG_PC)==self.stop and u.reg_read(UC_ARM_REG_SP)==self.sp,
                "core did not return")
        x=u.reg_read(UC_ARM_REG_R0)
        return x if x<0x80000000 else x-0x100000000

def exercise(model,image,entry,logs):
    s=Session(model,image,entry)
    n=len(s.keys)
    def expect(op,rc,key=0,val=0):
        require(s.call(op,key,val)==rc,f"core op={op} field={key} want={rc}")
    expect(4,0)
    expect(1,-1,n,0)
    expect(2,-1,255)
    expect(99,-1)
    require(not s.calls,"illegal operation touched bus")
    values={k:one(logs[0],k).value for k in s.keys}
    for i,k in enumerate(s.keys):
        for failure,rc in (("busy",-2),("mismatch",-3)):
            s.fault=(failure,i)
            expect(1,rc,i,values[k])
            expect(4,(1<<i)-1)
        s.fault=None
        expect(1,0,i,values[k])
        expect(2,values[k],i)
    expect(4,(1<<n)-1)
    for i,k in enumerate(s.keys):
        s.fault=("mismatch",i)
        expect(1,-3,i,values[k]^1)
        s.fault=("busy",i)
        expect(5,-16-i)
    s.fault=None
    for row in logs:
        s.regs={k:one(row,k).value for k in s.keys}
        expect(5,0)
        require(s.regs==values,"replay mismatch")
    expect(3,0)
    expect(4,0)
    previous=s.calls
    expect(5,0)
    s.u.mem_write(s.state,b"\xff"*4)
    expect(5,-4)
    expect(3,0)
    require(previous==s.calls,"empty/corrupt replay used bus")
    return dict(entry=hex(entry),keys=s.keys,replays=len(logs),bus_calls=s.calls,
                boundary="emulated caller, RAM and bus; no wired dispatch or automatic wake")
