"""S7 pinned C codec, in-process only. No HID, updater, persistent DLL, or device handles."""
import _ctypes
import ctypes as C
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.path.insert(0,str(ROOT/'stage3'))
from host import CALLBACK,CC,LOCK
from tables import require

DRIVER=Path(os.environ.get('S7_DRIVER',r'<SET_ENV_S7_DRIVER_PATH>'))
PINS={
    'settings.h':'0bba3cd944a0c11e903c8fde3e09ff0ac08827ddb256b92cf4efd87dae4a8cb3',
    'settings.c':'f25faf21bec917a9777ecf29c8395c173615818ee27255a05275410e156ac500',
    'transport.c':'b755d5952fcf55f83bcea55ea2ae16bce2f39213c54cd6f9f289cb170917a9ab',
}

def checked(path,pin):
    body=path.read_bytes()
    require(sha256(body).hexdigest()==pin,'unapproved S7 input: '+path.name)
    return body

def source():
    files={k:checked(DRIVER/k,p).decode('utf8') for k,p in PINS.items()}
    raw=files['transport.c']
    t=raw[raw.index('static BYTE packetXor('):raw.index('static int exchange(')]
    raw=files['settings.c']
    s=raw[raw.index('static int spi('):raw.index('typedef struct { Byte bank')]
    template=checked(ROOT/'stage3/host.c',
        'dbad70990b8bec35f121a7d3a9987217ab6ee5be9c2efb1fc2fbdcaf10ceb4b5').decode('utf8')
    pre=template[:template.index('/* TRANSPORT_SLICE */')]
    post=template[template.index('__declspec(dllexport)'):]
    # The native commandStatus also owns the real device lock and current device.
    # Only its exchange arguments are modeled here, using a fixed mock TX.
    return pre+"""
enum {ST_IO_ERROR=-1,ST_SHORT_REPLY=-2,MOUSE_TX=0x1f};
"""+t+"""
static int commandStatus(int cls,int cmd,BYTE *args,int n,BYTE *out,int *outStatus) {
    int status=ST_IO_ERROR;
    int ok=exchangeStatus(1,MOUSE_TX,cls,cmd,args,n,out,&status);
    if(outStatus) *outStatus=status;
    return ok;
}
"""+s+post

@contextmanager
def native_driver():
    import pefile
    checked(CC,'923f073994b3756c68a65462eb07da805855a465ae66217f6dfde462b61dd2e7')
    text=source()
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        dll=Path(tmp)/'codec7.dll'
        subprocess.run([str(CC),'-shared','-O2','-Wall','-Wextra','-Werror',
                        '-Wl,--no-insert-timestamp','-x','c','-','-o',str(dll)],
                       input=text.encode('utf8'),check=True,cwd=tmp,timeout=30,
                       env=dict(os.environ,PATH=str(CC.parent)+';'+os.environ['PATH']))
        with pefile.PE(str(dll)) as pe:
            deps={lib.dll.lower() for lib in pe.DIRECTORY_ENTRY_IMPORT}
            require(deps<={b'kernel32.dll',b'msvcrt.dll',b'ucrtbase.dll'} and
                    not hasattr(pe,'DIRECTORY_ENTRY_DELAY_IMPORT'),'unexpected imports')
        lib=C.CDLL(str(dll))
        alive=False
        try:
            fn=lib.offline_io
            fn.argtypes=[CALLBACK]+[C.c_int]*5
            fn.restype=C.c_int
            alive=True
            def invoke(*args):
                with LOCK:
                    if not alive: raise RuntimeError('offline driver closed')
                    return fn(*args)
            yield invoke
        finally:
            with LOCK:
                alive=False
                _ctypes.FreeLibrary(lib._handle)
