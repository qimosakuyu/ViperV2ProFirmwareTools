"""Only write to stage3. Original files, stage2 and hardware stay read-only."""
import os,sys,json,subprocess,hashlib
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path[:0]=[str(ROOT/'stage2'),str(ROOT)]
from build_core import extract
from tables import require,digest,BASE,decode
from compact import pack
from lab import ENGINES,publish
from verify_link import inputs

PID={'v2':0xa5,'dav4':0xbe}
PARENT={
('v2','result'):'67c7de64587d0e4a3a4f99155be9ff4372e0f1897278939c6167d247ec30e1db',
('dav4','result'):'54d98dc372ed28440c6b4e53700a516f1e3469aaecce1d9e12e70ffd9c7be159',
('v2','tuned'):'eb0064c8d5457ba58b9cf631f019b8791b9f7eff7fdcf181deb57d402c4df853',
('dav4','tuned'):'9ddc1e7576ae0819e69c0220cf7567878ae16d02b07b567b67f8c72e4f4037c9'}

def compile_endpoint(model):
    cc=ROOT/'.compiler'
    env=dict(os.environ,ZIG_GLOBAL_CACHE_DIR=str(cc/'cache'),ZIG_LOCAL_CACHE_DIR=str(cc/'local'))
    out=HERE/'work'/(model+'-endpoint.o')
    out.parent.mkdir(exist_ok=True)
    subprocess.run([str(cc/'ziglang'/'zig.exe'),'cc','-target','thumb-freestanding-eabi',
        '-mcpu=cortex_m4','-Oz','-Wall','-Wextra','-Werror','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fno-jump-tables',
        f'-DFIELDS={7 if model=="v2" else 9}',f'-DMODEL={PID[model]}','-c','endpoint.c',
        '-o',str(out)],cwd=HERE,env=env,check=True)
    return extract(out.read_bytes())

def assemble(model,path,variant,code):
    parent=ROOT/'stage2'/variant
    raw=ENGINES[model].load(path)
    old=(parent/(model+'.offline.bin')).read_bytes()
    require(digest(old)==PARENT[model,variant] and len(old)==len(raw),'stage2 mismatch')
    _,windows=pack(model,raw,decode(model,raw),raw)
    parts=[]
    for window in windows[:3]:
        parts.append((int(window['gap'],16)+3)&~3)
    origin=parts[2]
    offset=origin-BASE[model]
    require(origin+len(code)<=int(windows[2]['stop'],16) and
            old[offset:offset+len(code)]==bytes(len(code)),'run overflow')
    body=old[:offset]+code+old[offset+len(code):]
    meta=dict(model=model,variant=variant,pid=PID[model],scope='simulator-only',parts=parts,
              parent_sha256=digest(old),component_sha256=digest(raw),bytes=len(body),
              sha256=digest(body),endpoint_bytes=len(code),endpoint_sha256=digest(code))
    name=model+'-'+variant
    print(name,hex(origin),len(code),len(body),digest(body))
    return {name+'.offline.bin':body,name+'.json':(json.dumps(meta,indent=2)+'\n').encode()}

if __name__=='__main__':
    results={}
    for model,path in inputs():
        code=compile_endpoint(model)
        for variant in ('result','tuned'):
            results.update(assemble(model,path,variant,code))
    publish(results,HERE/'images','--emit' not in sys.argv)
