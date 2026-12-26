"""Build and check reproducible offline artifacts. No updater or device transport."""
import argparse
import json
from pathlib import Path
from v2 import engine as v2
try:
    from dav4 import engine as dav4
except ImportError:
    dav4 = None
from tables import decode, digest, ENTRIES, groups, inventory, plan, require, PIN
import compact
import emulate
import runtime

ENGINES = {"v2": v2, **({"dav4": dav4} if dav4 is not None else {})}
DEFAULT = {"v2":[7000],"dav4":[4000,10000]}

def unique(pairs):
    obj=dict(pairs)
    require(len(obj)==len(pairs),"duplicate JSON key")
    return obj

def build(model,stock,profile):
    require(digest(stock)==PIN[model],"unrecognized stock")
    require(type(profile) is dict and set(profile)<={"model","thresholds","rules"}
            and profile.get("model")==model,"wrong profile/model")
    thresholds=profile.get("thresholds",DEFAULT[model])
    require(type(thresholds) is list and len(thresholds)==len(DEFAULT[model])
            and all(type(x) is int for x in thresholds),"invalid thresholds")
    engine=ENGINES[model]
    routed=engine.patch(stock,*thresholds)
    routing=engine.verify(stock,routed,*thresholds)
    require(routing.get("ok",routing.get("result")=="verified_offline"),str(routing))
    logs=decode(model,stock)
    edits,expected=plan(model,stock,profile.get("rules",[]),logs)
    data=bytearray(routed)
    for off,val in edits.items():
        require(routed[off]==stock[off],"overlapping policy")
        data[off]=val
    plain=bytes(data)
    require(decode(model,plain)==expected,"wrong plain events")
    packed,windows=compact.pack(model,plain,expected,stock)
    sample,entry=runtime.place(model,packed,windows)
    images={"plain":plain,"compact":packed,"core-lab":sample}
    results={}
    for name,image in dict(stock=stock,**images).items():
        events,stack=emulate.check(model,image,logs if name=="stock" else expected,0xA6)
        results[name]=dict(bytes=len(image),sha256=digest(image),arm_events=events,
                           max_call_stack=stack,changed_bytes=sum(a!=b for a,b in zip(stock,image)))
    abi=runtime.exercise(model,sample,entry,expected)
    report=dict(model=model,offline_only=True,profile=profile,threshold_only_check=routing,
                modes=[hex(i) for i in ENTRIES[model]],fields=groups(model),
                before=inventory(model,logs),after=inventory(model,expected),
                changed_fields=[dict(mode=m,key=a.key,va=hex(a.source),old=a.value,new=b.value)
                    for m,(row,new) in enumerate(zip(logs,expected)) for a,b in zip(row,new) if a!=b],
                windows=windows,compact_padding=sum(w["spare"] for w in windows),
                images=results,core=abi)
    files={name+".offline.bin":body for name,body in images.items()}
    files["report.json"]=(json.dumps(report,ensure_ascii=False,indent=2)+"\n").encode()
    return files

def publish(files,out,check=False):
    if not check:
        out.mkdir(exist_ok=False)
        for name,data in files.items():
            with (out/name).open("xb") as fp:
                fp.write(data)
    for name,data in files.items():
        path=out/name
        require(path.is_file() and not path.is_symlink() and path.read_bytes()==data,
                "output differs: "+name)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model",choices=ENGINES)
    parser.add_argument("original",type=Path)
    parser.add_argument("output",type=Path)
    parser.add_argument("--profile",type=Path)
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    original=args.original
    pre=digest(original.read_bytes())
    stock=ENGINES[args.model].load(original)
    profile={"model":args.model} if not args.profile else json.loads(
        args.profile.read_text(encoding="utf-8"),object_pairs_hook=unique)
    files=build(args.model,stock,profile)
    require(digest(original.read_bytes())==pre,"original drifted")
    publish(files,args.output,args.check)
    for name,data in files.items():
        print("PASS",args.model,name,len(data),digest(data))

if __name__=="__main__":
    main()
