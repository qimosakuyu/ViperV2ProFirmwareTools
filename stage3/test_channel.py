"""Acceptance checks: host C codec -> ARM endpoint -> emulated sensor, never HID."""
import ctypes as C
import json
from operator import xor
from functools import reduce
from concurrent.futures import ThreadPoolExecutor
from channel import (Channel,PID,HERE,STATE,SET,GET,MODE,QUERY,CLEAR,REPLAY,request)
from host import native_driver,CALLBACK
from console import choices,profile,validate,experiment,read
from dav4bus.probe import SOURCE
from integration import routes
from tables import groups,require
from lab import DEFAULT,unique
from unicorn import UC_HOOK_CODE

def rejects(fn,why,err=ValueError):
    try:
        fn()
    except err as exc:
        require(why in str(exc),f'unexpected failure: {exc}')
        return
    raise AssertionError('accepted '+why)

def codec(driver):
    for offset,value in [(None,0),(0,1),(1,3),(2,44),(6,3),(7,0),(8,0),
                         (9,1),(10,0),(11,3),(12,0),(89,0)]:
        seen=[]
        @CALLBACK
        def respond(tx,rx):
            p=bytearray(C.string_at(tx,91))
            seen.append(bytes(p))
            p[1],p[9]=2,170
            if offset is not None:
                p[offset]=value
            p[89]=reduce(xor,p[3:89],0) ^ int(offset==89)
            C.memmove(rx,bytes(p),91)
            return 1
        result=driver(respond,165,SET,7,66,55)
        require(result==(55 if offset is None else -1) and seen==[request(SET,7,66,55)],
                f'host reply byte {offset}: {result}')
    require(driver(respond,0,SET,7,66,55)==-1 and len(seen)==1,'wrong device')

def framing(new):
    c=new()
    a=request(SET,7,66,55)
    def send(pkt=a,n=1,epoch=c.epoch,pid=c.pid):
        return c._process(pkt,epoch,n,pid)
    rejects(lambda:send(a[:-1]),'91 bytes')
    for i in range(91):
        bad=bytearray(a)
        bad[i]^=1
        require(send(bytes(bad))[0]==-21 and not c.b.trace,'bad frame '+str(i))
    for bad in (request(SET,7,67,55),request(GET,7,66,1),request(CLEAR,7),
                request(0),request(6),request(SET,0,127,1)):
        require(send(bad)[0]==-22 and not c.b.trace,'bad command')
    for args in [dict(epoch=0),dict(epoch=c.epoch^1),dict(pid=0),dict(n=0)]:
        require(send(**args)[0]==-20 and not c.b.trace,'bad identity')
    first=send()
    require(first[0]==0 and first[1][9]==170 and c.b.trace,'missing first write')
    require(send()==first and not c.b.trace,'duplicate wrote twice')
    require(send(request(SET,7,66,56))[0]==-23 and send(n=3)[0]==-23 and
            not c.b.trace,'sequence conflict')
    require(send(request(QUERY),2)[0]==0 and send()[0]==-23,'reordered request')

def faults(new):
    c=new()
    key=c.b.keys[0]
    c.loss='ack'
    require(c.io(SET,key,55)==55 and len(c.history)==2 and c.history[0][4]
            and c.history[1][1]==GET and sum(t==('write',*key,55)
            for h in c.history for t in h[3])==1,'lost ACK duplicate')
    c.b.data[key]=54
    require(c.control(REPLAY)==0 and c.io(GET,key)==55,'replay failed')
    require(c.control(CLEAR)==0 and c.control(QUERY)==0x30000 and
            c.io(GET,key)==55,'clear is forget, not restore')
    for kind,reason in [('reset','stale/absent receipt'),('damaged','bad response')]:
        c=new()
        c.loss=kind
        rejects(lambda:c.io(SET,key,55),reason)
        rejects(lambda:c.control(CLEAR),'channel unavailable')
        rejects(lambda:c._process(request(CLEAR),c.epoch,2,c.pid),'channel unavailable')
        require(c.seq==1 and c.blocked,'unsafe retry')
    c=new()
    c.b.fault=('busy',None)
    rejects(lambda:c.io(SET,key,55),'driver rejected')
    require(len(c.history)==3 and all(h[2]==-3 and not h[3] for h in c.history),'busy retry')
    for problem in [('lost',(127,7)),('ack',key),('read_ack',key),('mismatch',key),
                    ('silent',key),('lost',(127,0))]:
        c=new()
        c.b.fault=problem
        rejects(lambda:c.io(SET,key,55),'driver rejected')
        require(c.seq==1 and c.control(QUERY)==0x20000,'unknown after failed set')
        if problem==('lost',(127,7)):
            require(all(t[2]==127 for t in c.history[0][3]),'write after failed page')
        rejects(lambda:c.control(CLEAR),'negative control')
        rejects(lambda:c.io(GET,key),'driver rejected')
        require(c.history[-1][2]==-9 and not c.b.trace,'unknown not isolated')
    c=new()
    c.b.fault=('ack',key)
    rejects(lambda:c.io(SET,key,55),'driver rejected')
    c.b.fault=None
    b=c.b
    crc=STATE+4+((len(b.keys)+3)&~3)
    for bit in range(64):
        addr=crc+bit//8
        saved=b.peek(addr)
        b.byte(addr,saved^(1<<(bit%8)))
        rejects(lambda:c.control(QUERY),'negative control')
        rejects(lambda:c.control(CLEAR),'negative control')
        rejects(lambda:c.io(SET,key,11),'driver rejected')
        rejects(lambda:c.io(GET,key),'driver rejected')
        require(all(h[2]==-2 and not h[3] for h in c.history[-4:]),'corrupt state cleared')
        b.byte(addr,saved)
    require(c.control(QUERY)==0x20000,'lost quarantine')
    c=new()
    with ThreadPoolExecutor(4) as pool:
        vals=list(range(16))
        require(list(pool.map(lambda x:c.io(SET,key,x),vals))==vals,'thread collision')
    require([h[1] for h in c.history]==[SET,GET]*16,'split write/readback')

def profiles(new,m,v):
    options=choices(m,v)
    for i in range(len(options)):
        p=profile(m,v,dict.fromkeys(groups(m),i))
        result=experiment(new(),v,p)
        require(result['active_mask']==(1<<len(p['fields']))-1,'missing field')
    group=next(iter(groups(m)))
    p=profile(m,v,{group:0})
    experiment(new(),v,p)
    for k,val in [('model','dummy'),('pid',0),('variant','other'),('image',''),
                  ('fields',{}),('unexpected',1)]:
        rejects(lambda:validate(m,v,{**p,k:val}),'identity or content')
    for n in (-1,True,len(options)):
        rejects(lambda:profile(m,v,{group:n}),'invalid mode')
    rejects(lambda:json.loads('{"a":1,"a":1}',object_pairs_hook=unique),'duplicate')
    if v=='result':
        p=json.loads((HERE/('example-'+m+'.json')).read_text(),object_pairs_hook=unique)
        experiment(new(),v,p)
        rejects(lambda:validate(m,'tuned',p),'identity or content')
    return len(options)

def all_routes(new,m,v):
    c=new()
    b=c.b
    hits=[]
    if m=='dav4':
        b.u.hook_add(UC_HOOK_CODE,lambda u,a,size,x:hits.append(a),begin=0xe080724,end=0xe080724)
    for i,key in enumerate(b.keys):
        c.io(SET,key,100+i)
    target=read(c)
    thresholds=DEFAULT[m] if v=='result' else ([6400] if m=='v2' else [3200,12000])
    count=0
    for q,mode,mem,cache,after in routes(m,thresholds):
        for addr,val in mem.items():
            b.byte(addr,val)
        for arg in (q,q<<16):
            for previous in (255,after):
                if m=='dav4':
                    b.byte(SOURCE+0x2b,4)
                b.byte(cache,previous)
                before=len(hits)
                require(b.call(MODE,arg)==0 and b.peek(cache)==after,'mode cache')
                if m=='dav4':
                    require(len(hits)-before==int(previous!=after) and not b.lock_stack and
                            not b.lock,'DAV4 conditional post or lock')
                require(read(c)==target,'lost overlay after route')
                count+=1
    return count,len(hits)

def main():
    with native_driver() as driver:
        codec(driver)
        for m in PID:
            for v in ('result','tuned'):
                def new(): return Channel(m,v,driver)
                framing(new)
                faults(new)
                n=profiles(new,m,v)
                count,hits=all_routes(new,m,v)
                print(m,v,'PASS',n,'full profiles + subset;',count,'routes;',hits,
                      'special post hits; 91 damaged packets; 64 checksum/status flips',flush=True)
    rejects(lambda:driver(None,165,SET,7,66,55),'driver closed',RuntimeError)
    print('PASS closed driver, C codec, ARM endpoint, simulated bus only')

if __name__=='__main__': main()
