"""Compare stock and lossless compact tables for every possible byte read from 00:40."""
from pathlib import Path
from dataclasses import replace
from v2 import engine as v2
from dav4 import engine as dav4
import tables as t
from compact import pack
from emulate import check

def sweep(model, stock):
    first = t.decode(model,stock,0)
    packed,_ = pack(model,stock,first,stock)
    count = 0
    for seed in range(256):
        logs = []
        for row in first:
            read = any(e.kind=="read" for e in row)
            logs.append([replace(e,value=seed if e.kind=="read" else (seed&252)|(e.value&3))
                         if read and e.key=="00:40" else e for e in row])
        for image in (stock,packed):
            n,_ = check(model,image,logs,seed)
            count += n
    print(model,"PASS",len(first)*512,"ARM runs",count,"events",t.digest(packed),flush=True)

if __name__=="__main__":
    import sys
    sweep("v2",v2.load(Path(sys.argv[1])))
    sweep("dav4",dav4.load(Path(sys.argv[2])))
