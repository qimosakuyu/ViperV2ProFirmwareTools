"""S7 controller-observation trial. No firmware files modified; no device access."""
import sys,os,subprocess,tempfile
from functools import lru_cache
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(ROOT/'stage5'))
from guard import anchors,reference,route,base
from channel import Channel,PORT,STATE,QUERY,GET,SET,MODE,WAKE,words,LOCK
from native import R0,LR,PC
from console import validate
from tables import require,digest,trace
from build_core import extract
from v2init.probe import prime,builtin
from codec.current import native_driver
from unicorn import UC_PROT_READ,UC_PROT_EXEC,UC_HOOK_CODE

# These addresses belong only to Unicorn, outside both firmware components.
CODE=0x21200000
OBS=CODE+0xc00
ROWS=STATE+0x300

@lru_cache(maxsize=1)
def compile_guard():
    cc=ROOT/'.compiler'
    env=dict(os.environ,ZIG_GLOBAL_CACHE_DIR=str(cc/'cache'),ZIG_LOCAL_CACHE_DIR=str(cc/'local'))
    with tempfile.TemporaryDirectory(dir=HERE) as temp:
        out=Path(temp)/'guard.o'
        subprocess.run([str(cc/'ziglang'/'zig.exe'),'cc','-target','thumb-freestanding-eabi',
            '-mcpu=cortex_m4','-Oz','-Wall','-Wextra','-Werror','-fno-stack-protector',
            '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fno-jump-tables',
            '-c','guarded.c','-o',str(out)],cwd=HERE,env=env,check=True)
        code=extract(out.read_bytes())
    require(digest(code)=='93b4885192d3fbe23a26a5fd518fac74ea328c2f9c98ad71fd1180f6515fa02d',
            'unexpected guarded ARM build')
    return code

@lru_cache(maxsize=1024)
def predict40(mode,prior):
    # The factory DAV4 tables modify bits of the existing 00:40. Do not
    # assume that every transition starts with the boot fixture's 0xA6.
    values=[e.value for e in trace('dav4',base('dav4'),mode,prior)
            if e.kind=='write' and e.key=='00:40']
    require(len(values)==1,'unexpected 00:40 write pattern')
    return values[0]

def rows(m,v,mode,keys,init,default40=None):
    ref=reference(m,v)[mode].copy()
    source=anchors(m,v).copy()
    if m=='dav4':
        require(type(default40) is int and 0<=default40<=255,'missing 00:40 history')
        ref[0,64]=default40
    if m=='v2':
        require(init['07:51']==22 and ref[0,81]==0,'missing initializer')
        ref[7,81]=init['07:51']
        source[7]=(81,)
        if init['00:7A'] is not None and init['00:7A']!=ref[6,122]:
            ref[0,122]=init['00:7A']
            source[6]=(122,)
    body=bytearray()
    for p,r in keys:
        checks=source[p]
        require(len(checks)<=4 and r not in checks,'invalid anchor')
        row=bytearray([len(checks),p,r,0])
        for a in checks:
            require(ref[0,a]!=ref[p,a] and (p,a) not in keys,'aliased anchor')
            row.extend((a,ref[0,a],ref[p,a]))
        body.extend(row.ljust(16,b'\x00'))
    return bytes(body)

class Bench:
    """Own one serialized CPU from cold init to the end of an experiment."""
    def __init__(self,m,v,driver,conditional=False):
        require(type(conditional) is bool and (not conditional or m=='v2'),'wrong initialization')
        self.m,self.v,self.conditional=m,v,conditional
        self.c=c=Channel(m,v,driver)
        self.b=b=c.b
        self.init=prime(b,table=builtin() if conditional else None) if b.v2 else {}
        self.selected={}
        self.tries=self.completed=self.checks=self.transfers=0
        self.requested=0
        self.expected_rows=None
        self.dead=False
        self.inflight=None
        self.fault=False
        self.mode=None
        self.default40=0xa6  # initial value set by the simulator, never a hardware claim
        code=compile_guard()
        u=b.u
        u.mem_map(CODE,4096,UC_PROT_READ|UC_PROT_EXEC)
        u.mem_write(CODE,code)
        u.mem_write(OBS,b'\x70\x47')
        u.mem_write(PORT+12,words(OBS|1))
        u.mem_write(PORT+20,words(CODE|1,ROWS,len(b.keys)))
        for a in [OBS,CODE,b.rd,b.wr]:
            u.hook_add(UC_HOOK_CODE,self.monitor,begin=a,end=a)
        self.armed=False

    def counter(self):
        return self.b.irq_count if self.b.v2 else len(self.b.polls)

    def finish_io(self):
        if self.inflight is None:
            return True
        start,expected,field=self.inflight
        self.inflight=None
        if self.counter()-start!=expected:
            self.fault=True
        elif field:
            self.completed+=1
        return not self.fault

    def monitor(self,u,pc,size,ctx):
        # No b.page, b.data, b.last or transfer truth is available to this rule.
        b=self.b
        if pc==CODE:
            self.assert_rows()
            self.transfers+=1
            self.requested+=int(u.reg_read(R0+2)<256)
            self.armed=True
            return
        if pc in (b.wr,b.rd):
            require(self.finish_io(),'unfinished preceding transfer')
            writing=pc==b.wr
            field=writing and self.armed and u.reg_read(R0)!=127
            self.tries+=int(field)
            expected=2 if not writing and b.v2 else 1
            self.inflight=(self.counter(),expected,field)
            return
        op=u.reg_read(R0+1)
        require(op in (256,257,258),'unexpected observer code')
        if op==258:
            require(self.inflight is not None and self.armed,'missing controller operation')
            self.checks+=1
        ok=self.finish_io() and b.peek(b.flag)==int(not b.v2) and not b.lock
        if op in (256,257):
            self.armed=False
        if not ok: self.fault=True
        u.reg_write(R0,int(ok))
        u.reg_write(PC,u.reg_read(LR))

    def retire(self):
        self.dead=self.c.blocked=True

    def assert_rows(self):
        n=16*len(self.b.keys)
        require(self.expected_rows is not None and
                bytes(self.b.u.mem_read(ROWS,n))==self.expected_rows,'guard table drift')

    def once(self,fn,*args):
        with LOCK:
            require(not self.dead and not self.c.blocked,'retired simulator')
            try:
                value=fn(*args)
                require(not self.fault and self.inflight is None,'controller evidence missing')
                return value
            except Exception:
                self.retire()
                raise

    def _route(self,i,spec=None,yaxis=False,cached=False):
        b=self.b
        q,expected,mem,cache,after=spec or route(self.m,self.v,i)
        require(expected==i and (not cached or self.mode==i and b.peek(cache)==after),
                'cannot fabricate a cache hit')
        for a,val in mem.items(): b.byte(a,val)
        if not cached: b.byte(cache,255)
        if self.mode is not None: self.assert_rows()
        if self.m=='dav4' and not cached:
            self.default40=predict40(i,self.default40)
        self.expected_rows=rows(self.m,self.v,i,b.keys,self.init,self.default40)
        b.u.mem_write(ROWS,self.expected_rows)
        self.armed=False
        old=self.transfers
        require(b.call(MODE,q<<16 if yaxis else q)==0 and b.peek(cache)==after,'mode or replay failed')
        require(self.transfers-old==len(self.selected),'incomplete automatic replay')
        self.mode=i
        if self.selected: self._verify()

    def switch(self,i):
        self.once(self._route,i)

    def _read(self,k):
        require(self.mode is not None and self.supported(k),'field withheld')
        return self.c.io(GET,k)

    def supported(self,k):
        return bool(self.b.peek(ROWS+16*self.b.keys.index(k)))

    def _apply(self,fields):
        require(self.mode is not None and not self.selected and fields,'fresh route required')
        require(all(self.supported(k) for k in fields),'missing independent page evidence')
        # Preflight every requested field before the first data write.
        for k in fields:
            require(self._read(k)==reference(self.m,self.v)[self.mode][k],'baseline drift')
        for k,x in fields.items():
            require(self.c.io(SET,k,x)==x,'write not acknowledged')
            self.selected[k]=x
        self._verify()

    def _verify(self):
        self.assert_rows()
        require(all(self.supported(k) for k in self.selected),'lost guard')
        mask=sum(1<<self.b.keys.index(k) for k in self.selected)
        require(self.c.control(QUERY)==mask,'not committed')
        for k in self.b.keys:
            if self.supported(k):
                expected=self.selected.get(k,reference(self.m,self.v)[self.mode][k])
                require(self._read(k)==expected,'readback or adjacent field changed')

    def apply(self,p,only_0742=False):
        validate(self.m,self.v,p)
        fields={tuple(int(x,16) for x in k.split(':')):v for k,v in p['fields'].items()}
        if only_0742:
            require(self.m=='v2' and set(p['donors'])=={'timing'},'07:42 preview needs V2 timing only')
            fields={(7,66):fields[7,66]}
        self.once(self._apply,fields)

    def verify(self):
        self.once(self._verify)

    def _wake(self):
        require(self.selected,'empty wake')
        # The lab supplies the event; active sensor values get discarded, not anchors.
        for k,v in self.selected.items(): self.b.data[k]=v^255
        for k in self.selected: self._read(k)  # reject missing anchors before any replay
        old=self.transfers
        require(self.b.call(WAKE)==0 and self.transfers-old==len(self.selected),'wake replay')
        self._verify()

    def wake(self):
        self.once(self._wake)

def run(m,v,p,driver,conditional=False,only_0742=False):
    validate(m,v,p)
    lab=Bench(m,v,driver,conditional)
    lab.switch(0)
    lab.apply(p,only_0742)
    for i in range(len(reference(m,v))):
        lab.switch(i)
    lab.wake()
    require(lab.tries==lab.completed<=lab.requested==len(lab.selected)*(len(reference(m,v))+2),
            'field write count')
    return dict(model=m,variant=v,conditional=conditional,scope='offline simulation only',
        modes=len(reference(m,v)),fields=len(lab.selected),attempts=lab.tries,
        completed=lab.completed,unchanged=lab.requested-lab.tries,
        completion_checks=lab.checks,transactions=lab.c.seq,
        arm_bytes=len(compile_guard()),arm_sha256=digest(compile_guard()),hardware_confirmed=False)
