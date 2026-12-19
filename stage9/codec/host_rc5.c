/* Stage 9 RC5 (7eb5f30) native offline harness. No Windows HID/SetupAPI, handles or I/O.
 * The only transport is a synchronous, in-process test callback.
 * RC5 devices.h, devices.c, settings.h (FrameSyncInfo/frameSyncLocksFps),
 * transport.c (packetXor..exchangeStatus), and settings.c (spi) slices are injected
 * by rc5.py after exact SHA-256 verification.
 */
#include <stddef.h>
#include <string.h>
#include <wchar.h>

typedef unsigned char BYTE, Byte;
typedef int HANDLE;
typedef int (*Exchange)(const BYTE *, BYTE *);

enum {
    INVALID_HANDLE_VALUE = -1,
    REPORT_BYTES = 91,
    ARG_BYTES = 80,
    ST_IO_ERROR = -1,
    ST_SHORT_REPLY = -2,
    MOUSE_TX = 0x1f
};

static int activePid;
static int lastMockStatus;
static BYTE rx[REPORT_BYTES];
static Exchange send_frame;

/* DEVICES_H_SLICE */
/* DEVICES_C_SLICE */
/* FRAMESYNC_H_SLICE */

static int set_mock(HANDLE h, BYTE *p, int n) {
    if (h != 1 || n != REPORT_BYTES || !send_frame) return 0;
    memset(rx, 0, sizeof(rx));
    return send_frame(p, rx);
}

static int get_mock(HANDLE h, BYTE *p, int n) {
    if (h != 1 || n != REPORT_BYTES) return 0;
    memcpy(p, rx, REPORT_BYTES);
    return 1;
}

static const struct {
    int (*set)(HANDLE, BYTE *, int);
    int (*get)(HANDLE, BYTE *, int);
} api = {set_mock, get_mock};

static void Sleep(int unused) { (void)unused; }

/* TRANSPORT_SLICE */

static int commandStatus(int cls, int cmd, BYTE *args, int n, BYTE *out, int *outStatus) {
    int status = ST_IO_ERROR;
    int ok = exchangeStatus(1, MOUSE_TX, cls, cmd, args, n, out, &status);
    lastMockStatus = status;
    if (outStatus) *outStatus = status;
    return ok;
}

/* SETTINGS_SLICE */

__declspec(dllexport) int offline_io_status(
    Exchange fn, int model, int op, int bank, int reg, int val, int *outStatus) {
    int result = -1;
    int ok;
    if (outStatus) *outStatus = ST_IO_ERROR;
    if (send_frame || !fn || (op != 1 && op != 2) ||
        (unsigned)bank > 255 || (unsigned)reg > 127 || (unsigned)val > 255 ||
        (op == 2 && val)) {
        return -1;
    }
    send_frame = fn;
    activePid = model;
    lastMockStatus = ST_IO_ERROR;
    ok = spi(op, bank, reg, val, &result);
    send_frame = 0;
    if (outStatus) *outStatus = lastMockStatus;
    if (!ok || (op == 1 && result != val)) return -1;
    return result;
}

__declspec(dllexport) int offline_io(
    Exchange fn, int model, int op, int bank, int reg, int val) {
    return offline_io_status(fn, model, op, bank, reg, val, NULL);
}

__declspec(dllexport) int offline_raw_exchange(
    Exchange fn, int model, int txid, int cls, int cmd,
    const BYTE *args, int len, BYTE *out, int *outStatus) {
    int status = ST_IO_ERROR;
    int ok;
    if (outStatus) *outStatus = ST_IO_ERROR;
    if (send_frame || !fn) return 0;
    send_frame = fn;
    activePid = model;
    lastMockStatus = ST_IO_ERROR;
    ok = exchangeStatus(1, txid, cls, cmd, args, len, out, &status);
    send_frame = 0;
    lastMockStatus = status;
    if (outStatus) *outStatus = status;
    return ok;
}

__declspec(dllexport) int offline_frame_sync_locks_fps(int uncertain, unsigned char flags) {
    FrameSyncInfo fs;
    memset(&fs, 0, sizeof(fs));
    fs.supported = 1;
    fs.uncertain = uncertain;
    fs.flags = flags;
    return frameSyncLocksFps(&fs);
}

__declspec(dllexport) int offline_device_count(void) {
    int n = 0;
    (void)knownRazerDevices(&n);
    return n;
}

__declspec(dllexport) int offline_device_at(int index, int *outPid, unsigned int *outCaps) {
    int n = 0;
    const RazerDeviceInfo *list = knownRazerDevices(&n);
    if (!list || index < 0 || index >= n) return 0;
    if (outPid) *outPid = list[index].pid;
    if (outCaps) *outCaps = list[index].caps;
    return 1;
}
