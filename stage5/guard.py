"""Offline only. Independently exercise stock ARM helpers, without the proof callback.
Never interpret a controller-visible match as confirmation from a physical sensor.
"""
import sys,json
from functools import lru_cache
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'stage3'))
from evidence.observer import Watch,make
from assemble import inputs
from channel import PIN
from lab import ENGINES,DEFAULT
from tables import decode,digest,require,groups
from integration import routes
from console import validate

def pair(s):
    return tuple(int(x,16) for x in s.split(':'))

@lru_cache(maxsize=4)
def image(m,v):
    pin=PIN[m,v]
    body=(HERE.parent/'stage3/images'/f'{m}-{v}.offline.bin').read_bytes()
    require(digest(body)==pin,'image drift')
    return body

@lru_cache(maxsize=2)
def base(m):
    return ENGINES[m].load(dict(inputs())[m])

@lru_cache(maxsize=4)
def reference(m,v):
    raw=base(m)
    if v=='tuned':
        p=HERE.parent/('V2-sample' if m=='v2' else 'DAV4-sample')/'plain.offline.bin'
        raw=p.read_bytes()
        require(digest(raw)=={'v2':'1b6ce914e73122d372d0057e850f1bb0251f4cc3b7fb1af1aded77fcc562dcae',
                            'dav4':'fd42ba389b2cec367a1d8b6d201dd851a37f38d3cb8383d3a8d35e222ca3e5cb'}[m],
                'plain control drift')
    require(v in ('result','tuned'),'unknown variant')
    # Last write per register; 7F is the page selector, NOT an identity byte.
    return tuple({pair(e.key):e.value for e in log if e.kind=='write' and
                  not e.key.endswith(':7F')} for log in decode(m,raw))

def keys(m):
    return tuple(pair(k) for g in groups(m).values() for k in g)

@lru_cache(maxsize=4)
def anchors(m,v):
    modes=reference(m,v)
    out={}
    for page in sorted({p for p,r in keys(m)}):
        # Only compare stock table writes that are not user fields on either page.
        # Exclude 7F and any address absent, coincident or sentinel-valued on target.
        out[page]=tuple(reg for reg in range(127)
            if (page,reg) not in keys(m) and all((page,reg) in t and (0,reg) in t
                and t[page,reg] not in (0,255,t[0,reg]) for t in modes))
    return out

def route(m,v,mode):
    limits=DEFAULT[m] if v=='result' else ([6400] if m=='v2' else [3200,12000])
    return next(r for r in routes(m,limits) if r[1]==mode)

def board(m,v,mode):
    b=make(m,image(m,v))
    b.frames=[]
    q,_,mem,cache,after=route(m,v,mode)
    for a,val in mem.items():
        b.byte(a,val)
    b.byte(cache,255)
    b.call(q,0,direct=b.route)
    require(b.peek(cache)==after and b.trace,'uninitialized mode')
    # Only the fixture establishes the initial mode. The verifier gets no page oracle.
    actual={(p,r):val for op,p,r,val in b.trace if op=='write' and r!=127}
    # DAV4's executed post routine (not the stage-one decoder) sets four extra bytes
    # in this specific zero-initialized fixture. Do not rely on them as anchors.
    post={(24,65):2,(24,67):128,(24,71):33,(24,122):0} if m=='dav4' else {}
    require(actual=={**reference(m,v)[mode],**post},'mode trace drift')
    b.frames=[]
    if b.v2: b.irq_count=0
    else: b.polls.clear()
    b.selects=b.restores=0
    return b

class Halt(Exception):
    pass

class Bus:
    """This is the only input available to the decision rule. No page, data or proof."""
    def __init__(self,b):
        self.w=Watch(b)
        self.v2=b.v2
        self.count=0
        self.attempted=0
    def op(self,reg,val=None):
        if val is not None and reg!=127:
            self.attempted+=1
        try:
            value=self.w.op(reg,val)
        except ValueError as e:
            if self.v2 and str(e)=='test CPU budget exhausted':
                raise Halt('simulation-budget-exhausted') from e
            raise
        completed=self.w.records[-1][-1]
        if completed!=(2 if self.v2 and val is None else 1):
            raise Halt('completion-missing')
        if val is not None and reg!=127:
            self.count+=1
        return value

def check(io,m,v,mode,fields):
    """Preflight the entire subset before data writes. Stop on uncertainty.

    This experiment's assumed initial page is zero following a stock mode run.
    It cannot prove device identity, exclude bus races, or establish a safe read list.
    """
    ref=reference(m,v)[mode]
    wanted={pair(k):val for k,val in fields.items()}
    require(wanted and wanted.keys()<=set(keys(m)) and all(type(x) is int and 0<=x<=255
            for x in wanted.values()),'invalid field')
    guards=anchors(m,v)
    pages=sorted({p for p,r in wanted})
    missing=[p for p in pages if not guards[p]]
    if missing:
        return dict(status='no-distinct-anchor',missing=missing,writes=0,attempts=0)
    def witness(p,on):
        for r in guards[p]:
            if io.op(r)!=ref[(p if on else 0),r]:
                raise Halt('target-page-mismatch' if on else 'default-page-mismatch')
    def cycle(p,items,action):
        # No unconditional restore on controller timeout: a transfer may still be pending.
        witness(p,False)
        io.op(127,p)
        try:
            witness(p,True)
            for r,val in items:
                if action=='write':
                    io.op(r,val)
                expected=ref[p,r] if action=='baseline' else val
                if io.op(r)!=expected:
                    raise Halt('baseline-drift' if action=='baseline' else 'read-mismatch')
                witness(p,True)
        except Halt as e:
            if str(e) in ('completion-missing','simulation-budget-exhausted'):
                raise
            io.op(127,0)
            witness(p,False)
            raise
        io.op(127,0)
        witness(p,False)
    try:
        for action in ('baseline','write','verify'):
            for p in pages:
                cycle(p,[(r,x) for (page,r),x in wanted.items() if p==page],action)
    except Halt as e:
        return dict(status=str(e),writes=io.count,attempts=io.attempted,retire=True)
    return dict(status='consistent-not-proven',writes=io.count,attempts=io.attempted)

def inspect(m,v,p,mode=0):
    validate(m,v,p)
    b=board(m,v,mode)
    result=check(Bus(b),m,v,mode,p['fields'])
    result['physical_confirmation']=False
    return result

if __name__=='__main__':
    for m,v in PIN:
        print(m,v,json.dumps({f'{p:02X}':[f'{r:02X}' for r in rr]
                               for p,rr in anchors(m,v).items()}))
