from pathlib import Path
import sys, os, subprocess, hashlib
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path.insert(0,str(ROOT))
from build_core import extract

def compile_lab(model,bus=False):
    compiler=ROOT/'.compiler'
    env=dict(os.environ,ZIG_GLOBAL_CACHE_DIR=str(compiler/'cache'),ZIG_LOCAL_CACHE_DIR=str(compiler/'local'))
    obj=HERE/'work'/(model+('-bus.o' if bus else '.o'))
    obj.parent.mkdir(exist_ok=True)
    count={'v2':7,'dav4':9}[model]
    subprocess.run([str(compiler/'ziglang'/'zig.exe'),'cc','-target','thumb-freestanding-eabi',
        '-mcpu=cortex_m4','-Oz','-Wall','-Wextra','-Werror','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-fno-jump-tables',
        f'-DFIELDS={count}',*(['-DBUS_PART'] if bus else []),'-c','link.c','-o',str(obj)],cwd=HERE,env=env,check=True)
    return extract(obj.read_bytes())

if __name__=='__main__':
    for model in ('v2','dav4'):
        for bus in (False,True):
            data=compile_lab(model,bus)
            print(model,bus,len(data),hashlib.sha256(data).hexdigest())
