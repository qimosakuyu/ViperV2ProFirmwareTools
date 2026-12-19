"""No handles to devices: a synchronous in-process host <-> simulated ARM channel."""
from assemble import PID,HERE
from native import STATE,PORT,KEYS,words,MODE,WAKE,CLEAR,QUERY,SET,GET,REPLAY
from tables import require,digest
from dav4bus.probe import Probe
from fullv2 import V2
from host import CALLBACK,LOCK
import ctypes as C
import secrets,struct
from functools import reduce
from operator import xor

PIN={
('v2','result'):'0a3c573a98754f95b49307d4f90faa997e2b9a3579a7a7aeb67f6de7d73f93a7',
('v2','tuned'):'8d932b6a4cc3cab06ce4173096470c3e3ad6123f8bb6a0a58cc54d0d0cf48443',
('dav4','result'):'7420420a5b7c3f65cf1d4ea70dfbe5622ebb559cc3d0b7cc38d3bc15aacd4066',
('dav4','tuned'):'fc34e33ece92aa3f43ccec0f55a68d917441692118b472a5e49418f49ed6df78'}
SITES={'v2':(0x2d7d8,0x2da90,0x2dd54),'dav4':(0xe083158,0xe0835d4,0xe08098c)}
CTX=STATE+0x100
FRAME=STATE+0x180

def request(op,bank=0,reg=0,value=0):
    p=bytearray(91)
    p[2]=31
    p[6:13]=bytes((4,11,134,op,bank,reg,value))
    p[89]=reduce(xor,p[3:89],0)
    return bytes(p)

class Channel:
    def __init__(self,model,variant,driver):
        self.pin=PIN[model,variant]
        image=(HERE/'images'/f'{model}-{variant}.offline.bin').read_bytes()
        require(digest(image)==self.pin,'unapproved lab image')
        self.model,self.pid,self.driver=model,PID[model],driver
        sites=SITES[model]
        parts=[dict(address=hex(addr)) for addr in sites[:2]]
        self.entry=sites[2]
        self.b=V2(image,parts) if model=='v2' else Probe(image,parts,real_lock=True)
        self.epoch=secrets.randbelow(0xffffffff)+1
        self.seq=0
        self.blocked=False
        self.loss=None
        self.history=[]
        self.b.u.mem_write(CTX,words(STATE,PORT,sites[0]|1,KEYS,self.epoch,0,0,0))
        require(self.b.call(CLEAR)==0,'cold init')

    def _process(self,packet,epoch,seq,pid):
        with LOCK:
            require(not self.blocked,'channel unavailable')
            require(len(packet)==91,'frame must be 91 bytes')
            b=self.b
            b.u.mem_write(FRAME,words(epoch,seq,pid)+packet)
            try:
                rc=b.call(CTX,FRAME,direct=self.entry)
                return rc,bytes(b.u.mem_read(FRAME+12,91))
            except Exception:
                self.blocked=True
                raise

    def _exchange(self,packet):
        with LOCK:
            require(not self.blocked and self.seq<0xffffffff,'channel unavailable')
            self.seq+=1
            seq=self.seq
            try:
                rc,r=self._process(packet,self.epoch,seq,self.pid)
                return self._validate_response(packet,seq,rc,r)
            except Exception:
                self.blocked=True
                raise

    def _validate_response(self,packet,seq,rc,r):
        trace=self.b.trace.copy()
        require(rc==0,f'ARM rejection {rc}')
        if self.loss=='ack':
            # Read the stored receipt only. Never re-submit a write to recover it.
            self.loss=None
            r=None
        if self.loss=='reset':
            self.loss=None
            self.b.u.mem_write(CTX+16,bytes(16))
            r=None
        epoch,last,req,outcome=struct.unpack('<IIIi',self.b.u.mem_read(CTX+16,16))
        op,bank,reg,val=packet[9:13]
        k=self.b.keys.index((bank,reg)) if op in (1,2) else 0
        expected=(op<<16)|(k<<8)|val
        require(epoch==self.epoch and last==seq and req==expected,'stale/absent receipt')
        if r is None:
            require(outcome==0 and op==SET,'no verified write receipt')
            out=bytearray(packet)
            out[1]=2
            out[9]=0xaa
            out[89]=reduce(xor,out[3:89],0)
            r=bytes(out)
            recovered=True
        else:
            recovered=False
        if self.loss=='damaged':
            self.loss=None
            r=r[:89]+bytes([r[89]^1,0])
        require(r[0]==r[90]==0 and r[2:9]==packet[2:9] and not any(r[13:89])
                and r[89]==reduce(xor,r[3:89],0),'bad response')
        require(r[1]==(2 if outcome>=0 else 3) and
                r[9]==(170 if outcome>=0 else 187 if outcome==-3 else 189),'status conflict')
        if op!=QUERY:
            require(r[10:12]==packet[10:12],'wrong address')
        if outcome>=0:
            actual=int.from_bytes(r[10:13],'big') if op==QUERY else r[12]
            require(actual==(val if op==SET else outcome),'result conflict')
        else:
            require(r[12]==-outcome,'wrong error')
        self.history.append((seq,op,outcome,trace,recovered))
        return r

    def control(self,op):
        with LOCK:
            require(op in (CLEAR,QUERY,REPLAY),'wrong control')
            r=self._exchange(request(op))
            require(r[1]==2,'negative control reply')
            return int.from_bytes(r[10:13],'big')

    def io(self,op,key,val=0):
        with LOCK:
            require(op in (1,2) and key in self.b.keys and type(val) is int
                    and 0<=val<=255 and (op==1 or val==0),'bad field')
            errors=[]
            @CALLBACK
            def callback(tx,rx):
                try:
                    frame=C.string_at(tx,91)
                    require(frame==request(op,*key,val),'C encoder discrepancy')
                    C.memmove(rx,self._exchange(frame),91)
                    return 1
                except Exception as exc:
                    errors.append(exc)
                    return 0
            rc=self.driver(callback,self.pid,op,*key,val)
            if errors:
                raise errors[0]
            require(rc>=0,'C driver rejected exchange')
            if op==SET:
                # A success receipt by itself is never enough.
                try:
                    require(self.io(GET,key)==val,'independent readback failed')
                except Exception:
                    self.blocked=True
                    raise
            return rc
