"""A single ARM CPU runs router, mode tables, link and stock sensor helpers.
Only the lab calls link. No physical bus. All simulated RAM is test data."""
import struct
from compile_lab import HERE, ROOT, compile_lab
import emulate
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import UC_ARM_REG_R0 as R0, UC_ARM_REG_R4 as R4, UC_ARM_REG_R12 as IP
from unicorn.arm_const import UC_ARM_REG_SP as SP, UC_ARM_REG_LR as LR, UC_ARM_REG_PC as PC
from tables import BASE, digest, groups, require
from lab import ENGINES
from compact import pack
from tables import decode

MODE,SET,GET,CLEAR,QUERY,REPLAY,WAKE=range(7)
STATE,PORT,KEYS=0x21000000,0x21000040,0x21000080
STACK=0x21002000
DMA=0x40010000
def words(*x):
    return struct.pack('<'+'I'*len(x),*x)

def make(model,original,profile=None):
    raw=ENGINES[model].load(original)
    baseline=raw
    if profile is not None:
        from lab import build
        baseline=build(model,raw,profile)['plain.offline.bin']
    logs=decode(model,baseline)
    compressed,ranges=pack(model,baseline,logs,raw)
    image=bytearray(compressed)
    parts=[]
    for j in range(2):
        code=compile_lab(model,bool(j))
        slot=ranges[j]
        addr=(int(slot['gap'],16)+3)&~3
        i=addr-BASE[model]
        require(addr+len(code)<=int(slot['stop'],16) and image[i:i+len(code)]==bytes(len(code)),
                'insufficient space')
        image[i:i+len(code)]=code
        parts.append(dict(address=hex(addr),length=len(code),sha256=digest(code)))
    return bytes(image),parts,logs,baseline

class Board:
    def __init__(self,model,image,parts):
        self.model=model
        self.v2=v=model=='v2'
        self.base=b=BASE[model]
        self.entry,self.bus=[int(p['address'],16) for p in parts]
        self.keys=[tuple(int(x,16) for x in k.split(':')) for g in groups(model).values() for k in g]
        self.route,self.wr,self.rd=((0x2e230,0x393c4,0x3935c) if v else
                                     (0xe0847c0,0xe0977f8,0xe0977a8))
        self.flag=0x20003316 if v else 0x2300779e
        self.stop=b+0x100
        self.proof=b+0x120
        self.u=u=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
        def rom(addr,data):
            u.mem_map(addr,(len(data)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC)
            u.mem_write(addr,data)
        def ram(addr,n):
            u.mem_map(addr,n,UC_PROT_READ|UC_PROT_WRITE)
        rom(b,image)
        ram(STATE,8192)
        u.mem_write(KEYS,bytes(x for pair in self.keys for x in pair))
        u.mem_write(PORT,words(self.route|1,self.wr|1,self.rd|1,self.proof|1,KEYS,self.bus|1))
        if v:
            ram(0x20003000,4096)
            ram(0x2000f000,4096)
            stubs=[0x34a9e,0x34d40,0x34d04,0x39504]
        else:
            ram(0x23000000,0x8000)
            ram(0x2fc13000,4096)
            ram(DMA,4096)
            # Exact startup copy, including the two Thumb SPI functions and literals.
            addr=0xe06c79c-b
            rom(0x23020000,image[addr:addr+0xc898])
            u.mem_write(0x230003b0,words(DMA))
            self.byte(self.flag,1)
            stubs=[0x230263bc,0x23026368,0x2302c5d0,0xe094d84,0xe094e80,0xe080800,0xe097728]
            u.hook_add(UC_HOOK_MEM_WRITE,self.dma,begin=DMA,end=DMA)
        self.data={(0,64):166}
        self.page=0
        self.fault=None
        self.calls=[]
        self.trace=[]
        self.last=None
        self.partial=None
        self.low=STACK
        self.lock=0
        self.failed=False
        self.in_link=False
        self.injected=False
        for a in stubs+[self.proof,self.wr,self.rd,self.route,self.bus]:
            u.hook_add(UC_HOOK_CODE,self.hook,begin=a,end=a)

    def byte(self,addr,val):
        self.u.mem_write(addr,bytes([val]))

    def peek(self,addr):
        return self.u.mem_read(addr,1)[0]

    def event(self,reg,value=None):
        p=self.page
        key=(p,reg)
        if value is None:
            result=self.data.get(key,0)
            if self.fault==('mismatch',key) and self.in_link:
                result^=1
            self.trace.append(('read',p,reg,result))
            self.last=(p,reg,256+result)
            if self.in_link and self.fault==('read_ack',key):
                self.last=None
            return result
        self.trace.append(('write',p,reg,value))
        if self.in_link and self.fault==('lost',(reg,value)):
            self.last=None
            return
        if reg==127:
            self.page=value
        elif not (self.in_link and self.fault==('silent',key)):
            self.data[key]=value
        self.last=(self.page,reg,value)
        if self.in_link and self.fault==('ack',key):
            self.last=None

    def dma(self,u,kind,addr,size,value,ctx):
        require(size==4 and value==1,'unexpected DMA trigger')
        tx,n=struct.unpack('<II',u.mem_read(DMA+0x73c,8))
        rx,m=struct.unpack('<II',u.mem_read(DMA+0x704,8))
        require((tx,rx)==(0x2fc13040,0x2fc13000),'invalid DMA buffers')
        pkt=bytes(u.mem_read(tx,n))
        if self.fault==('timeout',None) and self.in_link:
            self.failed=True
            return
        if n==2 and m==0 and pkt[0]&128:
            self.event(pkt[0]&127,pkt[1])
        else:
            require(n==m==3 and pkt[0]<128 and pkt[1:]==b'\0\xff','invalid read encoding')
            self.byte(rx+2,self.event(pkt[0]))
        u.mem_write(DMA+0x108,words(1))

    def hook(self,u,addr,size,ctx):
        a,b,c,d=[u.reg_read(R0+i) for i in range(4)]
        sp=u.reg_read(SP)
        require(sp%8==0,'misaligned native call')
        self.low=min(self.low,sp)
        if addr in (self.route,self.bus):
            self.in_link=addr==self.bus
            self.calls.append('transfer' if self.in_link else 'route')
            return
        if addr in (self.wr,self.rd):
            self.last=None
            if self.fault==('partial',None) and not self.in_link and len(self.trace)==3 and not self.injected:
                self.byte(self.flag,int(self.v2))
                self.injected=True
            elif self.injected:
                self.byte(self.flag,int(not self.v2))
            if self.peek(self.flag)!=int(not self.v2):
                self.failed=True
            return # execute the real helpers, including busy/timeout exits
        result=0
        if addr==self.proof:
            if b==256:
                self.failed=False
                result=int(self.page==0 and self.peek(self.flag)==int(not self.v2)
                           and self.fault!=('busy',None))
            elif b==257:
                result=int(self.page==0 and self.lock==0 and not self.failed)
            else:
                result=int(self.last==(a,b,c) and self.page==a and not self.failed)
        elif addr==0x39504:
            require(a==0x2000f000 and c==0x2000f100 and self.peek(self.flag)==1,'V2 buffer/busy')
            x=self.peek(a)
            if (b,d)==(2,0) and x&128:
                self.event(x&127,self.peek(a+1))
            elif (b,d)==(1,0) and x<128:
                self.partial=x
            else:
                require((b,d)==(0,1) and self.partial==x,'V2 read framing')
                self.byte(c,self.event(x))
                self.partial=None
        elif addr==0xe094d84:
            self.lock+=1
        elif addr==0xe094e80:
            self.lock-=1
            require(self.lock==0,'DAV4 unbalanced modeled lock')
        for r in [R0+1,R0+2,R0+3,IP]:
            u.reg_write(r,0xA3000000+r)
        u.reg_write(R0,result)
        u.reg_write(PC,u.reg_read(LR))

    def call(self,op,arg=0,direct=None):
        u=self.u
        self.calls=[]
        self.trace=[]
        self.in_link=False
        self.failed=False
        self.injected=False
        self.last=None
        u.reg_write(SP,STACK)
        u.reg_write(LR,self.stop|1)
        for reg in range(R4,IP):
            u.reg_write(reg,0x11220000+reg)
        args=(STATE,PORT,op,arg) if direct is None else (op,arg)
        for i,v in enumerate(args):
            u.reg_write(R0+i,v)
        u.emu_start((self.entry if direct is None else direct)|1,self.stop,count=90000)
        require(u.reg_read(PC)==self.stop and u.reg_read(SP)==STACK and not self.lock,
                f"return boundary PC={u.reg_read(PC):#x}")
        require(all(u.reg_read(r)==0x11220000+r for r in range(R4,IP)),'saved registers')
        value=u.reg_read(R0)
        return value if value<0x80000000 else value-0x100000000
