"""Build in memory, exercise every route, compare the original component, then emit once."""
import json,sys
from native import (HERE,STATE,STACK,Board,make,MODE,SET,GET,CLEAR,QUERY,REPLAY,WAKE)
from integration import routes
from lab import DEFAULT,ENGINES,publish,unique
from verify import find
from tables import digest,require,one

def inputs():
    return [('v2',find('VIPER_V2_STOCK','ViperV2Pro_00A600A5_FirmwareUpdater_v2.01.01_r1.exe')),
            ('dav4',find('DAV4_STOCK','DeathAdderV4Pro_00BF00BE_FirmwareUpdater_v1.21.00_r1.exe'))]

def preset(board,mem,cache,prev):
    for addr,val in mem.items():
        board.byte(addr,val)
    board.byte(cache,prev)

def initialize(s):
    require(s.call(CLEAR)==0 and s.call(QUERY)==3<<16,'initial state')

def end_to_end(model,stock,image,parts,logs,thresholds):
    ref=Board(model,stock,parts)
    linked=Board(model,image,parts)
    initialize(linked)
    fields=linked.keys
    values=[one(logs[0],f'{p:02X}:{r:02X}').value for p,r in fields]
    for i,v in enumerate(values):
        require(linked.call(SET,(i<<8)|v)==0 and linked.call(GET,i<<8)==v,'live I/O')
    mask=(1<<len(fields))-1
    wanted=[]
    for (p,r),v in zip(fields,values):
        wanted.extend([('write',0,127,p),('write',p,r,v),('read',p,r,v),('write',p,127,0)])
    counts={'routes':0,'cache_hits':0,'factory_frames':0,'replay_frames':0,'wake_events':0}
    seen=set()
    for q,m,mem,cache,after in routes(model,thresholds):
        for x,y in [(q,0),(0,q)]:
            for previous in (255,after):
                # Independent control: unmodified ROM, no wrapper, same simulated inputs.
                initial={k:values[i]^255 for i,k in enumerate(fields)}
                initial.update({(0,64):166,(27,19):173})
                for board in (ref,linked):
                    board.data=initial.copy()
                    preset(board,mem,cache,previous)
                    for delta in (-1,1):board.byte(cache+delta,0x5a)
                ref.call(x,y,direct=ref.route)
                require(linked.call(MODE,(x<<16)|y)==0,'native link failure')
                require(linked.calls==['route']+['transfer']*len(fields),'no automatic transfer')
                require(linked.trace==ref.trace+wanted,'exact stock-prefix / replay-suffix mismatch')
                require(linked.data=={**ref.data,**dict(zip(fields,values))},'outside field allowlist')
                require(linked.page==ref.page==0,'bank after routing')
                require(linked.u.mem_read(cache-1,3)==ref.u.mem_read(cache-1,3)==bytes([90,after,90]),
                        'cached mode or adjacent bytes')
                require(bool(ref.trace)==(previous!=after),'cached path')
                seen.add(m)
                counts['routes']+=1
                counts['factory_frames']+=len(ref.trace)
                counts['replay_frames']+=len(wanted)
                counts['cache_hits']+=int(previous==after)
                require(linked.call(QUERY)==mask,'query')
        # Mode reset, RAM retained; WAKE is signaled by the lab, not actual power management.
        linked.data.clear()
        require(linked.call(WAKE)==0 and linked.trace==wanted and
                linked.data==dict(zip(fields,values)) and linked.page==0,'retained wake')
        counts['wake_events']+=1
    require(seen==set(range(len(logs))),'incomplete model coverage')
    counts['modes']=len(seen)
    counts['max_observed_callback_stack_bytes']=STACK-linked.low
    return counts

def failures(model,image,parts,thresholds):
    s=Board(model,image,parts)
    k=s.keys[0]
    n=len(s.keys)
    q,m,mem,cache,after=next(routes(model,thresholds))
    result=[]
    def test(name,ok):
        require(ok,name)
        result.append(name)
    test('uninitialized context',s.call(WAKE)==-2 and not s.trace)
    initialize(s)
    test('bad field',s.call(SET,n<<8)==-1 and not s.trace)
    test('unsupported operation',s.call(233)==-1 and not s.trace)
    test('no active fields',s.call(REPLAY)==0 and not s.trace and s.call(QUERY)==3<<16)
    s.byte(s.flag,int(s.v2))
    test('stock write suppressed',s.call(k[1],71,direct=s.wr)==int(s.v2) and not s.trace)
    test('stock read sentinel',s.call(k[1],direct=s.rd)==(0 if s.v2 else 255) and not s.trace)
    test('preflight blocks disabled bus',s.call(SET,42)==-3 and not s.trace)
    s.byte(s.flag,int(not s.v2))
    for i in range(n):
        require(s.call(SET,(i<<8)|(70+i))==0,'set')
    mask=(1<<n)-1
    for fault,rc in [(('busy',None),-3),(('lost',(127,k[0])),-4),(('lost',(k[1],70)),-5),
                     (('read_ack',k),-6),(('silent',k),-8),(('mismatch',k),-8),(('ack',k),-5)]:
        s.data[k]=11
        s.fault=fault
        code=s.call(WAKE)
        require(code==rc and s.page==0 and s.call(QUERY)==mask|65536,'pending after '+str(fault))
        s.fault=None
        test('recovery '+str(fault),s.call(REPLAY)==0 and s.data[k]==70 and s.call(QUERY)==mask)
    for i,key in enumerate(s.keys):
        s.fault=('ack',key)
        code=s.call(SET,(i<<8)|222)
        require(code==-5 and s.data[key]==222 and s.call(QUERY)==mask|65536,'lost ACK')
        s.fault=None
        test('prior target survives ACK loss '+str(i),s.call(REPLAY)==0 and s.data[key]==70+i)
    preset(s,mem,cache,255)
    s.fault=('ack',s.keys[-1])
    test('last replay fails after cache update',s.call(MODE,q)==-5 and
         s.peek(cache)==after and s.call(QUERY)==mask|65536)
    s.fault=None
    test('same-mode full retry',s.call(MODE,q)==0 and len(s.trace)==4*n and s.call(QUERY)==mask)
    prior=s.data.copy()
    test('clear is not restore',s.call(CLEAR)==0 and not s.trace and s.call(QUERY)==3<<16 and s.data==prior)
    require(s.call(SET,17)==0,'reset target')
    size=4+((n+3)&~3)+8
    saved=bytes(s.u.mem_read(STATE,size))
    for pos in [0,4,size-8,size-4]:
        for bit in range(8):
            s.byte(STATE+pos,saved[pos]^(1<<bit))
            require(s.call(WAKE)==-2 and not s.trace,'corruption was not stopped')
            s.u.mem_write(STATE,saved)
        test('8 bit errors rejected at offset '+str(pos),s.call(QUERY)==1)
    s.u.mem_write(STATE,bytes(size))
    test('lost wake context rejected',s.call(WAKE)==-2 and not s.trace)
    for fault,op,arg,rc in [(('lost',(127,0)),REPLAY,0,-7),(('partial',None),MODE,q,-9),
                             (('ack',s.keys[1]),SET,256+40,-5)]+(
                             [] if s.v2 else [(('timeout',None),REPLAY,0,-7)]):
        s=Board(model,image,parts)
        initialize(s)
        require(s.call(SET,17)==0,'setup')
        preset(s,mem,cache,255)
        s.fault=fault
        test('quarantine '+str(fault),s.call(op,arg)==rc and s.call(QUERY)==(2<<16)|1
             and s.call(CLEAR)==-9 and s.call(MODE,q)==-9 and not s.trace)
    return result

def verify(model,path,profile=None):
    original=digest(path.read_bytes())
    stock=ENGINES[model].load(path)
    image,parts,logs,baseline=make(model,path,profile)
    thresholds=(profile or {}).get('thresholds',DEFAULT[model])
    counts=end_to_end(model,baseline,image,parts,logs,thresholds)
    tests=failures(model,image,parts,thresholds)
    require(digest(path.read_bytes())==original,'input drift')
    report=dict(model=model,scope='offline simulation only; no hardware or updater',
        original_sha256=original,component_sha256=digest(stock),bytes=len(image),
        sample_sha256=digest(image),parts=parts,counts=counts,fault_checks=len(tests),checks=tests)
    if profile is not None:
        report.update(profile=profile,uncompressed_control=digest(baseline))
    print(model,'PASS',counts,len(tests),'checks',digest(image),flush=True)
    return {model+'.offline.bin':image,model+'.json':(json.dumps(report,indent=2)+'\n').encode()}

if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser()
    ap.add_argument('--emit',action='store_true',help='create a new output directory; never overwrite')
    ap.add_argument('--profiles',type=str,help='folder with v2-lab.json and dav4-lab.json')
    ap.add_argument('--out',type=str,help='new output folder for --emit or existing folder for verification')
    args=ap.parse_args()
    files={}
    for model,path in inputs():
        profile=None
        if args.profiles:
            from pathlib import Path
            profile=json.loads((Path(args.profiles)/(model+'-lab.json')).read_text(encoding='utf8'),
                               object_pairs_hook=unique)
            require(type(profile) is dict,'invalid profile')
        files.update(verify(model,path,profile))
    publish(files,HERE/(args.out or ('tuned' if args.profiles else 'result')),check=not args.emit)
    print('PASS exact output readback')
