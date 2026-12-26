"""00BE offline-only post-processing and DMA completion probe. No device I/O."""
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / ".vendor"), str(ROOT / "stage2"), str(ROOT)]
from verify import find
from dav4.engine import load, RADIO_SHA256
from native import Board, DMA, CLEAR, SET, MODE, QUERY, STATE, R0, PC, words
from integration import routes
from unicorn import UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_R12,
                               UC_ARM_REG_BASEPRI)

SAMPLE_SHA = "54d98dc372ed28440c6b4e53700a516f1e3469aaecce1d9e12e70ffd9c7be159"
META_SHA = "1362ac69f3f066f6a5c75f4e8e6fd578ebd9e12b6d849adbaae6c44693accf54"
POST = 0x0e080800
LOCK, UNLOCK = 0x0e094d84, 0x0e094e80
SOURCE = 0x23004998
TARGETS = (0x2300776f, 0x23007814, 0x23007813, 0x23007817,
           0x23007771, 0x23007816, 0x23007815)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def checked(path, digest):
    data = path.read_bytes()
    if sha(data) != digest:
        raise ValueError(f"SHA-256 mismatch: {path}")
    return data

class Probe(Board):
    def __init__(self, image, parts, delay=1, real_lock=False):
        self.delay = delay
        self.real_lock = real_lock
        self.pending = None
        self.polls = []
        self.post_log = []
        self.field_log = []
        self.lock_log = []
        self.lock_stack = []
        super().__init__("dav4", image, parts)
        if real_lock:
            # Single synthetic current task; no scheduler, waiters, or interrupts.
            self.u.mem_write(0x230076ac, words(0x23001000))
            self.byte(0x2300100e, 0x80)
        self.u.hook_add(UC_HOOK_MEM_WRITE, self.ram_write,
                        begin=min(TARGETS), end=max(TARGETS))
        self.u.hook_add(UC_HOOK_MEM_READ, self.poll,
                        begin=DMA+0x108, end=DMA+0x108)

    def hook(self, u, addr, size, ctx):
        if addr == POST:
            # Unlike stage2, execute the original body and its tail branches.
            self.post_log.append(addr)
            return
        if addr in (LOCK, UNLOCK):
            obj = u.reg_read(R0)
            require(not u.reg_read(UC_ARM_REG_SP)%8, "lock call alignment")
            if self.real_lock:
                depth = int.from_bytes(u.mem_read(obj+0xc,4),"little")
                require(depth==self.lock, "native lock depth")
                if depth:
                    require(int.from_bytes(u.mem_read(obj+8,4),"little")==0x23001000,
                            "native lock owner")
            self.lock_log.append((hex(addr), obj, self.lock))
            if addr == LOCK:
                self.lock_stack.append(obj)
                self.lock += 1
            else:
                require(self.lock_stack and self.lock_stack.pop()==obj, "lock ownership")
                self.lock -= 1
            if self.real_lock:
                return  # execute actual lock code in the uncontended single-task case
            for r in (R0+1,R0+2,R0+3,UC_ARM_REG_R12):
                u.reg_write(r,0xa3000000+r)
            u.reg_write(R0,0)
            u.reg_write(PC,u.reg_read(UC_ARM_REG_LR))
            return
        return super().hook(u, addr, size, ctx)

    def ram_write(self, u, kind, addr, size, value, ctx):
        if addr in TARGETS:
            self.field_log.append((hex(u.reg_read(PC)), hex(addr), size, value, self.lock))

    def dma(self, u, kind, addr, size, value, ctx):
        if size != 4 or value != 1 or self.pending is not None:
            raise ValueError("invalid DMA trigger")
        tx,n = struct.unpack("<II", u.mem_read(DMA+0x73c,8))
        rx,m = struct.unpack("<II", u.mem_read(DMA+0x704,8))
        if (tx,rx) != (0x2fc13040,0x2fc13000):
            raise ValueError("invalid DMA buffer")
        pkt = bytes(u.mem_read(tx,n))
        if not ((n,m)==(2,0) and pkt[0]&128 or
                n==m==3 and pkt[0]<128 and pkt[1:]==b"\0\xff"):
            raise ValueError("invalid framing")
        self.pending = (rx, n, m, pkt, 0)
        u.mem_write(DMA+0x108, words(0))

    def poll(self, u, kind, addr, size, value, ctx):
        if self.pending is None:
            return
        rx,n,m,pkt,c = self.pending
        c += 1
        self.pending = (rx,n,m,pkt,c)
        if self.delay is not None and c >= self.delay:
            if m == 0:
                self.event(pkt[0]&127,pkt[1])
            else:
                self.byte(rx+2,self.event(pkt[0]))
            u.mem_write(DMA+0x108, words(1))
            self.polls.append(c)
            self.pending = None

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def seed(b, mem, cache, previous):
    for addr,val in mem.items():
        b.byte(addr,val)
    b.byte(cache,previous)
    for i in range(7):
        b.byte(SOURCE+0x2b+i, 0x31+i)
    for i,addr in enumerate(TARGETS):
        b.byte(addr,0xa0+i)

def run():
    original = find("DAV4_STOCK","DeathAdderV4Pro_00BF00BE_FirmwareUpdater_v1.21.00_r1.exe")
    raw = load(original)  # validates pinned updater AND extracted component
    require(sha(raw)==RADIO_SHA256, "original component")
    image = checked(ROOT/"stage2/result/dav4.offline.bin", SAMPLE_SHA)
    meta = json.loads(checked(ROOT/"stage2/result/dav4.json", META_SHA))
    parts = meta["parts"]
    for part in parts:
        off = int(part["address"],16)-0x0e06c000
        require(sha(image[off:off+part["length"]])==part["sha256"],"part hash")
    stock, linked = Probe(raw,parts), Probe(image,parts)
    require(linked.call(CLEAR)==0,"clear")
    vals = [(0x50+i) for i in range(len(linked.keys))]
    for i,v in enumerate(vals):
        require(linked.call(SET,(i<<8)|v)==0,"set")
    mask = (1<<len(vals))-1
    count=0
    modes=set()
    examples={}
    for q,mode,mem,cache,after in routes("dav4",[4000,10000]):
        for previous in (255,after):
            for x,y in ((q,0),(0,q)):
                for b in (stock,linked):
                    seed(b,mem,cache,previous)
                    b.post_log.clear()
                    b.field_log.clear()
                    b.lock_log.clear()
                    b.polls.clear()
                    b.data.clear()
                    b.page=0
                stock.call(x,y,direct=stock.route)
                require(linked.call(MODE,(x<<16)|y)==0, f"mode {mode}")
                require(linked.trace[:len(stock.trace)]==stock.trace,"stock prefix")
                require(linked.call(QUERY)==mask, "query")
                require(all(linked.data.get(k)==v for k,v in zip(linked.keys,vals)), "replay")
                require(linked.post_log==stock.post_log,"post occurrence")
                require(linked.field_log==stock.field_log,"RAM writes differ")
                require(linked.lock_log==stock.lock_log,"lock order differs")
                require(not stock.lock_stack and not linked.lock_stack and
                        stock.lock==linked.lock==0, "lock pairing")
                if stock.post_log:
                    require([(int(w[1],16),w[3]) for w in stock.field_log]==
                            list(zip(TARGETS,(0x32,0x33,0x34,0x35,0x31,0x36,0x37))),
                            "post source-to-destination")
                    require(all(w[4]==1 for w in stock.field_log),"outer lock")
                    examples.setdefault(mode,dict(writes=stock.field_log.copy(),
                        locks=stock.lock_log.copy(), frames=len(stock.trace),
                        final={hex(a):hex(stock.peek(a)) for a in TARGETS}))
                count+=1
                modes.add(mode)
    require(len(modes)==14, "mode coverage")
    # Exercise the real DMA polling loop, not a fake success return.
    delays=[]
    for d in (1,4,100,101,102,None):
        b=Probe(raw,parts,delay=d)
        result=b.call(0x42,0x66,direct=b.wr)
        delays.append(dict(completion_after_polls=d,return_value=result,
                           completed_polls=b.polls.copy(),frames=len(b.trace),
                           still_pending=b.pending is not None))
    require(all(v["frames"]==1 for v in delays[:3]),"delayed completion")
    require(delays[-1]["frames"]==0 and delays[-1]["still_pending"],"timeout")
    read_delays=[]
    for d in (1,101,102,None):
        b=Probe(raw,parts,delay=d)
        b.data[(0,0x42)]=255
        result=b.call(0x42,direct=b.rd)
        require(result==255 and len(b.trace)==int(d in (1,101)),"read sentinel")
        read_delays.append(dict(completion_after_polls=d,return_value=result,
                                frames=len(b.trace),still_pending=b.pending is not None))
    # Verify real lock code for each distinct mode on an uncontended task.
    real_count = 0
    seen = set()
    for q,mode,mem,cache,after in routes("dav4",[4000,10000]):
        if mode in seen:
            continue
        b = Probe(raw,parts,real_lock=True)
        pri=b.u.reg_read(UC_ARM_REG_BASEPRI)
        seed(b,mem,cache,255)
        b.call(q,0,direct=b.route)
        require(not b.lock_stack and not b.lock, "real lock nesting")
        require(bytes(b.u.mem_read(0x230067d0,8))==bytes(8), "real lock owner/depth")
        require(b.u.reg_read(UC_ARM_REG_BASEPRI)==pri, "BASEPRI restored")
        if b.post_log:
            require(any(x[2]==1 for x in b.lock_log), "nested real lock")
        seen.add(mode)
        real_count += 1
    print(json.dumps(dict(routes=count,modes=sorted(modes),post_examples=examples,
                          real_uncontended_lock_modes=real_count,dma=delays,
                          read_dma=read_delays),
                     ensure_ascii=False,indent=2))

if __name__=="__main__":
    run()
