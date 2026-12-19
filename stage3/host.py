"""Build the offline C driver shim. Exact local code provenance, no device module."""
from assemble import HERE
from tables import require,digest
import ctypes as C,subprocess,tempfile,os,threading
from pathlib import Path
from contextlib import contextmanager

DRIVER=Path(os.getenv('S3_DRIVER',r'<SET_ENV_S7_DRIVER_PATH>'))
CC=Path(os.getenv('S3_GCC',r'gcc.exe'))
CALLBACK=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_void_p)
LOCK=threading.RLock()
def source(name,pin,start,stop):
    data=(DRIVER/name).read_bytes()
    require(digest(data)==pin,'unapproved RazerConfig source '+name)
    text=data.decode('utf8')
    return text[text.index(start):text.index(stop,text.index(start))]

@contextmanager
def native_driver():
    require(digest(CC.read_bytes())=='923f073994b3756c68a65462eb07da805855a465ae66217f6dfde462b61dd2e7','compiler drift')
    text=(HERE/'host.c').read_text(encoding='utf8')
    text=text.replace('/* TRANSPORT_SLICE */',source('transport.c',
        '13d5a909d8dc3887df19bf935dcdbc416e2d8843f51dd07c8ad81f8d447fbc8a',
        'static BYTE packetXor(', 'static int exchange('))
    text=text.replace('/* SETTINGS_SLICE */',source('settings.c',
        'd006634638002c16b1abfe8ebee5573d4dcd7121c6d1d13c373e928d3a6b7103',
        'static int spi(', 'typedef struct { Byte bank'))
    build=HERE/'work'
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=build) as temp:
        dll=Path(temp)/'host.dll'
        subprocess.run([str(CC),'-shared','-O2','-Wall','-Wextra','-Werror',
            '-Wl,--no-insert-timestamp','-x','c','-','-o',str(dll)],input=text.encode('utf8'),
            check=True,cwd=temp,env=dict(os.environ,PATH=str(CC.parent)+';'+os.environ['PATH']))
        import pefile
        with pefile.PE(str(dll)) as pe:
            deps={x.dll.lower() for x in pe.DIRECTORY_ENTRY_IMPORT}
            require(deps<={b'kernel32.dll',b'msvcrt.dll',b'ucrtbase.dll'},repr(deps))
        lib=C.CDLL(str(dll))
        fn=lib.offline_io
        fn.argtypes=[CALLBACK]+[C.c_int]*5
        fn.restype=C.c_int
        alive=True
        def invoke(*args):
            with LOCK:
                if not alive:
                    raise RuntimeError('offline driver closed')
                return fn(*args)
        try:
            yield invoke
        finally:
            import _ctypes
            with LOCK:
                alive=False
                _ctypes.FreeLibrary(lib._handle)
