"""Offline end-to-end: native dispatch -> selected tables -> native cache update."""
import os
from pathlib import Path
import json
from lab import ENGINES, build, DEFAULT, publish, unique
from tables import decode, plan, require
import emulate
import compact

def routes(model,thresholds):
    low=thresholds[0]
    if model=="v2":
        for flag,link,gate,choice in [(3,0,0,0),(1,2,7,0),(1,1,0,0),(1,2,8,255)]:
            for q in (low-1,low,min(65535,low+1)):
                m=(0 if q>=low else 1) if flag==3 or (link>1 and gate<8) else (3 if choice else 2)
                mem={0x20003050:flag,0x20003051:link,0x20003766:gate,0x2000362b:choice}
                yield q,m,mem,0x20003305,(3,4,1,0)[m]
    else:
        high=thresholds[1]
        for kind,sub,flag,base in [(4,0,0,11),(1,0,0,11),(1,2,0,8),(1,4,0,5),
                                   (1,5,0,2),(1,5,255,0),(1,5,3,2)]:
            for q in sorted({low-1,low,low+1,high-1,high,min(65535,high+1)}):
                upper= q>=high if flag==3 else q>high
                m=base+(2 if base and upper else int(q>low))
                mem={0x23007806:1,0x2300777b:kind,0x23004a9f:sub,0x230049a3:flag,0x2300778b:3}
                yield q,m,mem,0x23007818,m

def check(model,image,thresholds,logs):
    total=0
    seen=set()
    for q,mode,mem,cache,after in routes(model,thresholds):
        for x,y in [(q,0),(0,q)]:
            for previous in (after,255):
                config=(x,y,{**mem,cache:previous},cache,after)
                log,_=emulate.run(model,image,mode,166,config)
                expect=[] if previous==after else [(e.kind,e.key,e.value) for e in logs[mode]]
                if expect and model=="dav4" and mode<2:
                    expect.append(("helper","0xe097728",0))
                require(log==expect,f"native route mismatch {model} {mode} {config}")
                total+=1
                seen.add(mode)
    require(len(seen)==len(logs),"missing modes")
    return total

def reject(fn):
    try:
        fn()
    except (ValueError,FileExistsError,FileNotFoundError):
        return
    raise RuntimeError("negative control accepted")

def test(model,env,folder):
    path=Path(os.environ[env])
    stock=ENGINES[model].load(path)
    logs=decode(model,stock)
    profile=json.loads(Path(model+"-lab.json").read_text())
    files=build(model,stock,profile)
    publish(files,Path(folder),True)
    reject(lambda:publish(files,Path(folder)))
    broken=dict(files)
    broken["core-lab.offline.bin"]=b"bad"
    reject(lambda:publish(broken,Path(folder),True))
    require(build(model,stock,{"model":model})["plain.offline.bin"]==stock,"default drift")
    reject(lambda:build(model,stock[:-1],profile))
    reject(lambda:build(model,stock,{"model":"wrong"}))
    reject(lambda:build(model,stock,{"model":model,"extra":1}))
    reject(lambda:build(model,stock,{"model":model,"thresholds":[True]}))
    reject(lambda:ENGINES[model].load(Path("nonexistent-input-777.exe")))
    reject(lambda:compact.pack(model,stock,[],stock))
    reject(lambda:emulate.check(model,stock,[],0))
    reject(lambda:json.loads('{"a":1,"a":2}',object_pairs_hook=unique))
    rule=profile["rules"][0]
    for bad in [[rule,rule],[rule,{**rule,"to":"*"}],[{**rule,"to":True}],
                [{**rule,"from":-1}],[{**rule,"group":"unknown"}],[{}]]:
        reject(lambda:plan(model,stock,bad,logs))
    _,expected=plan(model,stock,profile["rules"],logs)
    n=check(model,stock,DEFAULT[model],logs)
    for k in ("plain","compact","core-lab"):
        n+=check(model,files[k+".offline.bin"],profile["thresholds"],expected)
    print(model,"PASS",n,"native routes,",len(logs),"modes, default identity, 16 negative controls")

if __name__=="__main__":
    test("v2","VIPER_V2_STOCK","V2-sample")
    test("dav4","DAV4_STOCK","DAV4-sample")
