"""Stage 9 RC5 (7eb5f30) pinned C codec adapter, in-process only.
No HID, updater, persistent DLL, or device handles. Never modifies stage7/stage8.
"""
import _ctypes
import ctypes as C
from contextlib import contextmanager
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'stage3'))
from host import CALLBACK, CC, LOCK
from tables import require

DRIVER = Path(os.environ.get(
    'S9_RC5_DRIVER',
    str(ROOT / 'RazerConfig-poll-review' / 'all-pids' / 'RazerConfig'),
))

PINS = {
    'devices.h': 'af1f16f4413b78aa22a544c60b23d8cca291128fbbce26ab5dc4e37968a535e2',
    'devices.c': '4ecc4406ad5cb2e5ba841f44f442d558d11c4c2b76c4602946551716e484b7da',
    'settings.h': 'f85b87f5f23690935e81ec164477d04d47b0dd5489f7a893f775660a12edd6b4',
    'settings.c': 'a396721c325abadcc7a7e1a94ac5c1fea8023090b06e4e8c1205151ac127b39a',
    'transport.c': '04b289008414db3fb23bf5fcc016c4880daac00dfc1370aaf0be5383eecd43fc',
}

GCC_PIN = '923f073994b3756c68a65462eb07da805855a465ae66217f6dfde462b61dd2e7'
HOST_PIN = 'b5e495f31cb3fc57ebc5264fe736148406081b209538fcaefcc8aac37b9f57a0'


def checked(path, pin):
    body = Path(path).read_bytes()
    require(sha256(body).hexdigest() == pin, 'unapproved S9 RC5 input: ' + Path(path).name)
    return body


def source(driver_dir=None, host_path=None):
    base = Path(driver_dir) if driver_dir else DRIVER
    files = {k: checked(base / k, p).decode('utf8').replace('\r\n', '\n') for k, p in PINS.items()}

    dev_h = files['devices.h']
    dev_c = files['devices.c'].replace('#include "devices.h"\n', '', 1)

    sh = files['settings.h']
    fs_start = sh.index('#define FS_FLAG_ENABLE')
    fs_end = sh.index('int frameSyncIsD2Mode(', fs_start)
    fs_h = sh[fs_start:fs_end]

    tr = files['transport.c']
    t_start = tr.index('static BYTE packetXor(')
    t_end = tr.index('/* Recheck the dock', t_start)
    t_slice = tr[t_start:t_end]

    sc = files['settings.c']
    s_start = sc.index('static int spi(')
    s_end = sc.index('typedef struct { Byte bank', s_start)
    s_slice = sc[s_start:s_end]

    tpl_path = Path(host_path) if host_path else (HERE / 'host_rc5.c')
    tpl = checked(tpl_path, HOST_PIN).decode('utf8').replace('\r\n', '\n')
    tpl = tpl.replace('/* DEVICES_H_SLICE */', dev_h)
    tpl = tpl.replace('/* DEVICES_C_SLICE */', dev_c)
    tpl = tpl.replace('/* FRAMESYNC_H_SLICE */', fs_h)
    tpl = tpl.replace('/* TRANSPORT_SLICE */', t_slice)
    tpl = tpl.replace('/* SETTINGS_SLICE */', s_slice)
    return tpl


class Rc5Driver:
    """In-process handle to the compiled RC5 codec DLL. Callable like stage3/stage7 driver."""

    def __init__(self, lib):
        self._lib = lib
        self._alive = True

        self._io = lib.offline_io
        self._io.argtypes = [CALLBACK, C.c_int, C.c_int, C.c_int, C.c_int, C.c_int]
        self._io.restype = C.c_int

        self._io_status = lib.offline_io_status
        self._io_status.argtypes = [
            CALLBACK, C.c_int, C.c_int, C.c_int, C.c_int, C.c_int, C.POINTER(C.c_int)
        ]
        self._io_status.restype = C.c_int

        self._raw = lib.offline_raw_exchange
        self._raw.argtypes = [
            CALLBACK, C.c_int, C.c_int, C.c_int, C.c_int,
            C.c_void_p, C.c_int, C.c_void_p, C.POINTER(C.c_int),
        ]
        self._raw.restype = C.c_int

        self._fs_locks = lib.offline_frame_sync_locks_fps
        self._fs_locks.argtypes = [C.c_int, C.c_ubyte]
        self._fs_locks.restype = C.c_int

        self._dev_count = lib.offline_device_count
        self._dev_count.argtypes = []
        self._dev_count.restype = C.c_int

        self._dev_at = lib.offline_device_at
        self._dev_at.argtypes = [C.c_int, C.POINTER(C.c_int), C.POINTER(C.c_uint)]
        self._dev_at.restype = C.c_int

    def _guard(self):
        if not self._alive:
            raise RuntimeError('offline RC5 driver closed')

    def __call__(self, *args):
        with LOCK:
            self._guard()
            return self._io(*args)

    def io_with_status(self, fn, model, op, bank, reg, val):
        with LOCK:
            self._guard()
            st = C.c_int(-1)
            res = self._io_status(fn, model, op, bank, reg, val, C.byref(st))
            return res, st.value

    def raw_exchange(self, fn, model, txid, cls, cmd, payload=b''):
        with LOCK:
            self._guard()
            in_buf = (C.c_ubyte * len(payload))(*payload) if payload else None
            out_buf = (C.c_ubyte * 80)()
            st = C.c_int(-1)
            ok = self._raw(
                fn, model, txid, cls, cmd,
                C.cast(in_buf, C.c_void_p) if in_buf is not None else None,
                len(payload),
                C.cast(out_buf, C.c_void_p),
                C.byref(st),
            )
            return ok, bytes(out_buf), st.value

    def frame_sync_locks_fps(self, uncertain, flags):
        with LOCK:
            self._guard()
            return bool(self._fs_locks(int(bool(uncertain)), flags & 0xFF))

    def devices(self):
        with LOCK:
            self._guard()
            n = self._dev_count()
            out = []
            for i in range(n):
                pid = C.c_int(0)
                caps = C.c_uint(0)
                require(self._dev_at(i, C.byref(pid), C.byref(caps)) == 1, 'device_at failed')
                out.append((pid.value, caps.value))
            return out

    def close(self):
        with LOCK:
            if self._alive:
                self._alive = False
                _ctypes.FreeLibrary(self._lib._handle)


@contextmanager
def native_rc5_driver(driver_dir=None):
    import pefile
    checked(CC, GCC_PIN)
    text = source(driver_dir)
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        dll = Path(tmp) / 'codec9_rc5.dll'
        subprocess.run(
            [
                str(CC), '-shared', '-O2', '-Wall', '-Wextra', '-Werror',
                '-Wl,--image-base,0x10000000,--no-insert-timestamp', '-x', 'c', '-', '-o', str(dll),
            ],
            input=text.encode('utf8'),
            check=True,
            cwd=tmp,
            timeout=30,
            env=dict(os.environ, PATH=str(CC.parent) + ';' + os.environ['PATH']),
        )
        with pefile.PE(str(dll)) as pe:
            deps = {lib.dll.lower() for lib in pe.DIRECTORY_ENTRY_IMPORT}
            require(
                deps <= {b'kernel32.dll', b'msvcrt.dll', b'ucrtbase.dll'}
                and not hasattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT'),
                'unexpected imports: ' + repr(deps),
            )
        lib = C.CDLL(str(dll))
        drv = Rc5Driver(lib)
        try:
            yield drv
        finally:
            drv.close()
