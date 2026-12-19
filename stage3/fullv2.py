"""Run stock GPIO, transfer and completion code inside the linked ARM simulation."""
from native import Board,words,require,SP,LR,PC,R0,R4,IP,STACK,STATE,PORT
from v2bus.probe import SPI,GPIO,NVIC,TX,RX,FLAG,BUSY
from unicorn import UC_HOOK_MEM_WRITE,UC_HOOK_CODE,UC_PROT_READ,UC_PROT_WRITE
import struct

class V2(Board):
    def __init__(self,image,parts):
        super().__init__('v2',image,parts)
        self.irq_count=0
        self.pending=False
        self.selected=False
        self.stalled=False
        self.page_fault=False
        u=self.u
        for address in (GPIO,SPI,NVIC):
            u.mem_map(address,4096,UC_PROT_READ|UC_PROT_WRITE)
        u.hook_add(UC_HOOK_MEM_WRITE,self.mmio,begin=SPI,end=SPI+4095)
        u.hook_add(UC_HOOK_MEM_WRITE,self.mmio,begin=GPIO,end=GPIO+4095)
        u.hook_add(UC_HOOK_CODE,self.poll,begin=0x39534,end=0x39534)

    def hook(self,u,addr,size,ctx):
        if addr in (0x34a9e,0x34d04,0x39504):
            return
        return super().hook(u,addr,size,ctx)

    def mmio(self,u,kind,addr,size,value,ctx):
        if addr in (GPIO+0x508,GPIO+0x50c) and value&(1<<17):
            self.selected=addr==GPIO+0x50c
        if addr!=SPI+0x10 or value!=1:
            return
        require(self.selected and self.peek(BUSY)==1 and not self.pending,'transfer outside CS')
        tx,n=struct.unpack('<II',u.mem_read(SPI+0x544,8))
        rx,m=struct.unpack('<II',u.mem_read(SPI+0x534,8))
        require(tx==TX and rx==RX,'wrong SPI address')
        if (n,m)==(2,0):
            cmd,val=u.mem_read(TX,2)
            require(cmd&128,'bad SPI command')
            self.event(cmd&127,val)
        elif (n,m)==(1,0):
            self.partial=self.peek(TX)
            require(self.partial<128,'bad read')
        else:
            require((n,m)==(0,1) and self.partial is not None,'bad RX length')
            self.byte(RX,self.event(self.partial))
            self.partial=None
        self.pending=True

    def poll(self,u,pc,size,ctx):
        if self.pending and not self.stalled:
            u.emu_stop()

    def call(self,op,arg=0,direct=None):
        u=self.u
        self.calls,self.trace=[],[]
        self.in_link=self.failed=self.injected=False
        self.last=None
        u.reg_write(SP,STACK)
        u.reg_write(LR,self.stop|1)
        for reg in range(R4,IP):
            u.reg_write(reg,0x11220000+reg)
        for i,v in enumerate((STATE,PORT,op,arg) if direct is None else (op,arg)):
            u.reg_write(R0+i,v)
        pc=self.entry if direct is None else direct
        for _ in range(256):
            u.emu_start(pc|1,self.stop,count=20000)
            pc=u.reg_read(PC)
            if pc==self.stop:
                break
            require(pc==0x39534 and self.pending and not self.stalled,'test CPU budget exhausted')
            saved=u.context_save()
            u.mem_write(SPI+0x118,words(1))
            u.reg_write(LR,self.stop|1)
            u.emu_start(0x2d55d,self.stop,count=100)
            require(u.reg_read(PC)==self.stop and self.peek(FLAG)==1 and
                    bytes(u.mem_read(SPI+0x118,4))==bytes(4),'completion callback failed')
            u.context_restore(saved)
            self.pending=False
            self.irq_count+=1
        require(pc==self.stop and u.reg_read(SP)==STACK and not self.pending and not self.selected,
                'bad SPI return')
        require(all(u.reg_read(r)==0x11220000+r for r in range(R4,IP)),'saved reg')
        rc=u.reg_read(R0)
        return rc if rc<0x80000000 else rc-0x100000000
