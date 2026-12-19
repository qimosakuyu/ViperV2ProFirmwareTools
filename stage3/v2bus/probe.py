"""只读 V2 原包；模拟 SPI 外设与中断投递，绝不连接设备。"""
from pathlib import Path
import hashlib
import json
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / '.vendor'))
from verify import find
from v2.engine import load, BASE, RAW_SHA256
from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS,
                     UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC,
                     UC_HOOK_CODE, UC_HOOK_MEM_WRITE)
from unicorn.arm_const import (UC_ARM_REG_R0 as R0, UC_ARM_REG_LR as LR,
                               UC_ARM_REG_PC as PC, UC_ARM_REG_SP as SP)

SPI = 0x4002F000
GPIO = 0x50000000
NVIC = 0xE000E000
FLAG = 0x20003315
BUSY = 0x20003316
TX = 0x2000F000
RX = 0x2000F100
STOP = BASE + 0x100
STAGE2_SHA = '67c7de64587d0e4a3a4f99155be9ff4372e0f1897278939c6167d247ec30e1db'

def sha(x):
    return hashlib.sha256(x).hexdigest()

def check(ok, msg):
    if not ok:
        raise AssertionError(msg)

class Board:
    def __init__(self, image, *, ignore_page=False, absent=False):
        self.u = u = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        u.mem_map(BASE, (len(image)+4095)&~4095, UC_PROT_READ|UC_PROT_EXEC)
        u.mem_write(BASE, image)
        for a,n in [(0x20000000,0x10000),(SPI,4096),(GPIO,4096),(NVIC,4096)]:
            u.mem_map(a,n,UC_PROT_READ|UC_PROT_WRITE)
        self.ignore_page, self.absent = ignore_page, absent
        self.page = 0
        self.regs = {(0,0x42):0x31, (7,0x42):0x31}
        self.wire, self.gpio, self.nvic = [], [], []
        self.returns = []
        self.cs_high = True
        self.pending = False
        self.polls = self.total_polls = self.irq = self.delays = 0
        self.fault = None
        self.action = None
        self.partial = None
        u.hook_add(UC_HOOK_MEM_WRITE,self.mmio,begin=SPI,end=SPI+0xfff)
        u.hook_add(UC_HOOK_MEM_WRITE,self.mmio,begin=GPIO,end=GPIO+0xfff)
        u.hook_add(UC_HOOK_MEM_WRITE,self.mmio,begin=NVIC,end=NVIC+0xfff)
        for a in [0x39534,0x34D40]:
            u.hook_add(UC_HOOK_CODE,self.code,begin=a,end=a)

    def w(self,a):
        return struct.unpack('<I',self.u.mem_read(a,4))[0]

    def put(self,a,v):
        self.u.mem_write(a,struct.pack('<I',v))

    def byte(self,a):
        return self.u.mem_read(a,1)[0]

    def mmio(self,u,access,addr,size,value,ctx):
        if addr in (GPIO+0x508,GPIO+0x50c):
            check(size==4,'GPIO width')
            if value & (1<<17):
                self.cs_high = addr==GPIO+0x508
                self.gpio.append('high' if self.cs_high else 'low')
        elif NVIC <= addr < NVIC+4096:
            self.nvic.append((hex(addr),value))
        elif addr==SPI+0x10 and value==1:
            check(not self.cs_high,'SPI started with CS high')
            tx,n,rx,m = (self.w(SPI+0x544),self.w(SPI+0x548),
                         self.w(SPI+0x534),self.w(SPI+0x538))
            check((tx,rx)==(TX,RX),'unexpected buffers')
            pkt = bytes(u.mem_read(tx,n))
            ret = None
            if (n,m)==(2,0) and pkt[0]&0x80:
                reg,val = pkt[0]&0x7f,pkt[1]
                if not self.absent:
                    if reg==127:
                        if not self.ignore_page:
                            self.page=val
                    else:
                        self.regs[self.page,reg]=val
            elif (n,m)==(1,0) and pkt[0]<128:
                self.partial=pkt[0]
            elif (n,m)==(0,1) and self.partial is not None:
                ret = 255 if self.absent else self.regs.get((self.page,self.partial),0)
                u.mem_write(rx,bytes([ret]))
                self.partial=None
            else:
                raise AssertionError(f'unknown frame {n}/{m} {pkt.hex()}')
            self.wire.append((pkt.hex(),m,ret))
            self.pending=True
            self.polls=0

    def code(self,u,addr,size,ctx):
        if addr==0x34D40:
            # 延时函数的实际时钟/驻留 RAM 未模拟。只记录调用并返回。
            self.delays+=1
            u.reg_write(PC,u.reg_read(LR))
            return
        self.polls+=1
        self.total_polls+=1
        if self.pending and self.fault=='no_dispatch' and self.polls==3:
            self.put(SPI+0x118,1)
        if self.pending and self.fault not in ('no_end','no_dispatch') and self.polls>=3:
            self.action='irq'
            u.emu_stop()
        elif self.polls>=1000:
            self.action='poll_limit'
            u.emu_stop()

    def interrupt(self):
        # 人工投递完成事件；真正执行 0x2D55C 的原厂处理代码。
        u=self.u
        saved=u.context_save()
        self.put(SPI+0x118,1)
        u.reg_write(LR,STOP|1)
        u.emu_start(0x2D55C|1,STOP,count=100)
        check(u.reg_read(PC)==STOP,'completion handler did not return')
        check(self.w(SPI+0x118)==0 and self.byte(FLAG)==1,
              'completion handler did not clear event/set flag')
        u.context_restore(saved)
        self.pending=False
        self.irq+=1

    def call(self,fn,a,b=0,fault=None):
        u=self.u
        self.fault=fault
        self.action=None
        self.polls=0
        u.reg_write(SP,0x2000E000)
        u.reg_write(LR,STOP|1)
        u.reg_write(R0,a)
        u.reg_write(R0+1,b)
        pc=fn
        for _ in range(8):
            self.action=None
            u.emu_start(pc|1,STOP,count=100000)
            if self.action=='irq':
                self.interrupt()
                pc=u.reg_read(PC)
            elif self.action=='poll_limit':
                return None
            else:
                check(u.reg_read(PC)==STOP and u.reg_read(SP)==0x2000E000,
                      f'bad return {u.reg_read(PC):#x}')
                result=u.reg_read(R0)
                self.returns.append((hex(fn),result,self.byte(FLAG),self.byte(BUSY)))
                return result
        raise AssertionError('interrupt loop limit')

    def wr(self,r,v):
        check(self.call(0x393C4,r,v) is not None,'write stalled')

    def rd(self,r):
        return self.call(0x3935C,r)

    def observe(self):
        return (self.wire.copy(),self.gpio.copy(),self.nvic.copy(),
                self.returns.copy(),self.delays,self.total_polls)

def run(image):
    tests={}
    b=Board(image)
    b.wr(127,7); b.wr(0x42,0x55)
    check(b.rd(0x42)==0x55,'normal readback')
    b.wr(127,0)
    check(b.page==0 and b.irq==5 and len(b.wire)==5,'normal frames/IRQ')
    tests['normal']={'frames':b.wire,'irq':b.irq,'gpio_edges':len(b.gpio),
                     'polls':b.total_polls,'nvic':b.nvic}

    busy=Board(image)
    busy.u.mem_write(BUSY,b'\x01')
    check(busy.rd(0x42)==0,'busy read sentinel')
    busy.wr(0x42,0x55)
    check(not busy.wire and not busy.gpio,'busy must not transfer')
    zero=Board(image)
    zero.regs[0,0x42]=0
    check(zero.rd(0x42)==0 and len(zero.wire)==2,'valid zero read')
    tests['busy']={'read':0,'frames':0,'writes_observable':False,
                   'valid_zero_read':0,'valid_zero_frames':2}

    stall=Board(image)
    check(stall.call(0x393C4,0x42,0x55,fault='no_end') is None,'no-end should stall')
    check(stall.byte(FLAG)==0 and stall.byte(BUSY)==1 and stall.pending,
          'stall state')
    tests['no_end']={'stop':'test budget, not firmware timeout','pc':'0x39534',
                     'polls':stall.polls,'busy':stall.byte(BUSY),
                     'sensor_model_may_already_have_write':stall.regs[0,0x42]}
    no_irq=Board(image)
    check(no_irq.call(0x393C4,0x42,0x55,fault='no_dispatch') is None,
          'unserviced END should stall')
    check(no_irq.w(SPI+0x118)==1 and no_irq.byte(FLAG)==0,'END without callback')
    tests['end_without_dispatch']={'event':1,'flag':0,'poll_limit':no_irq.polls}
    gate=Board(image)
    u=gate.u
    u.reg_write(SP,0x2000E000); u.reg_write(LR,STOP|1)
    u.emu_start(0x2D55C|1,STOP,count=100)
    check(u.reg_read(PC)==STOP and gate.byte(FLAG)==0,
          'handler must not set completion without END')
    tests['handler_without_end']={'flag':0}

    # 两条设备模型的主机可见序列完全相同，页选择是否生效却不同。
    good=Board(image); wrong=Board(image,ignore_page=True)
    for s in (good,wrong):
        s.wr(127,7)
    # 等同 stage2 proof 对页选择的关键条件；不是物理可读寄存器。
    select_proof=(good.page==7,wrong.page==7)
    check(select_proof==(True,False),'select proof must distinguish devices')
    for s in (good,wrong):
        s.wr(0x42,0x55)
        check(s.rd(0x42)==0x55,'counterexample readback')
        s.wr(127,0)
    check(good.observe()==wrong.observe(),'host observations differ')
    check(good.regs.get((7,0x42))==0x55 and wrong.regs.get((7,0x42))!=0x55
          and wrong.regs.get((0,0x42))==0x55,'counterexample ground truth')
    tests['wrong_page']={'host_observations_identical':True,
                        'stage2_style_select_proof':select_proof,
                        'good_page7':good.regs[7,0x42],
                        'wrong_page7':wrong.regs[7,0x42],
                        'wrong_page0':wrong.regs[0,0x42]}

    present=Board(image); absent=Board(image,absent=True)
    for s in (present,absent):
        s.wr(127,7); s.wr(0x42,255)
        check(s.rd(0x42)==255,'FF readback')
        s.wr(127,0)
    check(present.observe()==absent.observe(),'absent observations differ')
    tests['absent_ff']={'host_observations_identical':True,
                         'present_page7':present.regs[7,0x42],
                         'absent_model_has_no_sensor':True}
    return tests

def main():
    stock=load(find('VIPER_V2_STOCK',
                    'ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe'))
    check(sha(stock)==RAW_SHA256,'stock SHA')
    stage=(ROOT/'stage2/result/v2.offline.bin').read_bytes()
    meta=json.loads((ROOT/'stage2/result/v2.json').read_text(encoding='utf-8'))
    check(sha(stage)==STAGE2_SHA==meta['sample_sha256'],'stage2 SHA')
    for lo,hi in [(0x3935c,0x39408),(0x39504,0x3954c),(0x2d55c,0x2d57c)]:
        check(stock[lo-BASE:hi-BASE]==stage[lo-BASE:hi-BASE],
              f'changed helper {lo:#x}')
    results={'stock_sha256':sha(stock),'stage2_sha256':sha(stage)}
    for label,image in [('stock',stock),('stage2',stage)]:
        results[label]=run(image)
    check(results['stock']==results['stage2'],'stock/stage2 helper divergence')
    print(json.dumps(results,ensure_ascii=False,indent=2))

if __name__=='__main__':
    main()
