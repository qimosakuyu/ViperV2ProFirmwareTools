"""Produce auditable relocation-free Cortex-M Thumb objects with isolated Zig cc."""
import os
from pathlib import Path
import struct
import subprocess
from hashlib import sha256

ROOT = Path(__file__).resolve().parent

def extract(raw):
    if raw[:6] != b"\x7fELF\1\1" or raw[16:20] != b"\x01\0\x28\0":
        raise ValueError("not ARM ELF32 relocatable")
    off, = struct.unpack_from("<I",raw,32)
    size,count,names = struct.unpack_from("<HHH",raw,46)
    rows = [struct.unpack_from("<10I",raw,off+i*size) for i in range(count)]
    def span(i):
        a,n = rows[i][4:6]
        return raw[a:a+n]
    def name(i):
        return span(names)[rows[i][0]:].split(b"\0",1)[0]
    idx, = [i for i in range(count) if name(i) == b".text"]
    if any(r[1] in (4,9) and r[7]==idx and r[5] for r in rows):
        raise ValueError("unresolved .text relocation")
    sym, = [i for i,r in enumerate(rows) if r[1] == 2]
    labels = span(rows[sym][6])
    entries = [v for k,v,n,flags,other,section in struct.iter_unpack("<IIIBBH",span(sym))
               if labels[k:].split(b"\0",1)[0]==b"overlay" and section==idx]
    if entries != [1]:
        raise ValueError("expected Thumb entry at .text + 0")
    return span(idx)

def build():
    aux = ROOT/".compiler"
    env = dict(os.environ,ZIG_GLOBAL_CACHE_DIR=str(aux/"cache"),ZIG_LOCAL_CACHE_DIR=str(aux/"local"))
    for model,count in [("v2",7),("dav4",9)]:
        dest = aux/(model+".o")
        subprocess.run([str(aux/"ziglang"/"zig.exe"),"cc","-target","thumb-freestanding-eabi",
                        "-mcpu=cortex_m4","-Oz","-Wall","-Wextra","-Werror","-fno-stack-protector",
                        "-fno-unwind-tables","-fno-asynchronous-unwind-tables","-fno-jump-tables",
                        f"-DFIELDS={count}","-c","overlay.c","-o",str(dest)],cwd=ROOT,env=env,check=True)
        code = extract(dest.read_bytes())
        out = ROOT/(model+".thumb")
        if out.exists():
            if out.read_bytes() != code:
                raise ValueError("existing core differs: "+model)
        else:
            with out.open("xb") as f:
                f.write(code)
        print(model,len(code),sha256(code).hexdigest())

if __name__ == "__main__":
    build()
