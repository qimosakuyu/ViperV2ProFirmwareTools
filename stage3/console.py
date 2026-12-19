"""Offline-only profile preview and replay. Never opens a device or updater."""
import argparse,json
from pathlib import Path
from channel import Channel,PID,PIN,GET,SET,QUERY,MODE,WAKE,LOCK
from host import native_driver
from tables import require,groups,inventory,decode,digest
from lab import DEFAULT,unique
from integration import routes
from assemble import ROOT

def choices(model,variant):
    baseline=ROOT/('V2-sample' if model=='v2' else 'DAV4-sample')/'plain.offline.bin'
    if variant=='result':
        from verify_link import inputs
        from lab import ENGINES
        stock=ENGINES[model].load(dict(inputs())[model])
    else:
        stock=baseline.read_bytes()
        require(digest(stock)=={'v2':'1b6ce914e73122d372d0057e850f1bb0251f4cc3b7fb1af1aded77fcc562dcae',
                  'dav4':'fd42ba389b2cec367a1d8b6d201dd851a37f38d3cb8383d3a8d35e222ca3e5cb'}[model],
                'tuned control drift')
    return inventory(model,decode(model,stock))

def profile(model,variant,donors):
    options=choices(model,variant)
    require(type(donors) is dict and donors and set(donors)<=set(groups(model)),'invalid group')
    fields={}
    for group,n in donors.items():
        require(type(n) is int and 0<=n<len(options),'invalid mode number')
        fields.update(zip(groups(model)[group],bytes.fromhex(options[n][group]),strict=True))
    return dict(format='s3-offline-1',model=model,pid=PID[model],variant=variant,
                image=PIN[model,variant],donors=donors,fields=fields)

def validate(model,variant,p):
    require(type(p) is dict and type(p.get('fields')) is dict and
            all(type(v) is int for v in p['fields'].values()) and type(p.get('pid')) is int,
            'malformed profile')
    require(p==profile(model,variant,p.get('donors')),'profile identity or content mismatch')

def route_to(c,mode):
    thresholds=DEFAULT[c.model] if c.pin==PIN[c.model,'result'] else (
        [6400] if c.model=='v2' else [3200,12000])
    route=next(r for r in routes(c.model,thresholds) if r[1]==mode)
    q,_,mem,cache,after=route
    for addr,val in mem.items():
        c.b.byte(addr,val)
    # Deliberate invalid cache in the test fixture; zero is a real mode too.
    c.b.byte(cache,255)
    require(c.b.call(MODE,q)==0 and c.b.peek(cache)==after and c.b.trace,'mode initialization failed')

def read(c):
    return {f'{p:02X}:{r:02X}':c.io(GET,(p,r)) for p,r in c.b.keys}

def experiment(c,variant,p):
    # Always use a fresh simulator; no automatic hardware rollback.
    validate(c.model,variant,p)
    require(c.pin==p['image'] and not c.history,'not a fresh matching board')
    with LOCK:
        route_to(c,0)
        before=read(c)
        mask=0
        for i,(key,value) in enumerate(before.items()):
            if key not in p['fields']:
                continue
            k=c.b.keys[i]
            require(c.io(GET,k)==value,'baseline drift')
            c.io(SET,k,p['fields'][key])
            mask|=1<<i
        require(c.control(QUERY)==mask,'not committed')
        after=read(c)
        require(after=={**before,**p['fields']},'unconfirmed target')
        route_to(c,3 if c.model=='v2' else 13)
        switched=read(c)
        for k,v in p['fields'].items():
            require(switched[k]==v,'mode lost target')
        # Signal a synthetic WAKE after discarding only the active sensor values.
        for i,k in enumerate(switched):
            if k in p['fields']:
                c.b.data[c.b.keys[i]]=p['fields'][k]^255
        require(c.b.call(WAKE)==0 and read(c)==switched and c.control(QUERY)==mask,'wake failed')
        return dict(scope='simulator only',model=c.model,variant=variant,initial=before,
                    applied=after,switched=switched,verified_after_simulated_wake=True,
                    active_mask=mask,transactions=len(c.history))

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('model',choices=PID)
    ap.add_argument('--variant',choices=('result','tuned'),default='result')
    arg=ap.add_mutually_exclusive_group(required=True)
    arg.add_argument('--list',action='store_true')
    arg.add_argument('--from-mode',type=int)
    arg.add_argument('--load',type=Path)
    ap.add_argument('--save',type=Path)
    args=ap.parse_args()
    m,v=args.model,args.variant
    if args.list:
        if args.save: ap.error('--save needs a verified profile')
        for i,row in enumerate(choices(m,v)): print(i,row)
        return
    if args.load:
        require(args.load.stat().st_size<=8192,'profile too large')
        p=json.loads(args.load.read_text(encoding='utf-8'),object_pairs_hook=unique)
    else:
        p=profile(m,v,{group:args.from_mode for group in groups(m)})
    validate(m,v,p)
    with native_driver() as driver:
        result=experiment(Channel(m,v,driver),v,p)
    if args.save:
        require(args.save.suffix.lower()=='.json','JSON only')
        with args.save.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(p,f,indent=2)
        require(json.loads(args.save.read_text(encoding='utf-8'),object_pairs_hook=unique)==p,'save failed')
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
