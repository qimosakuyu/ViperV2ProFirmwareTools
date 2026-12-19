/* Native offline harness. No Windows HID/SetupAPI, handles or I/O.
 * The only transport is a synchronous, in-process test callback.
 * RazerConfig source slices are injected by host.py after exact SHA validation.
 */
#include <string.h>
typedef unsigned char BYTE,Byte;
typedef int HANDLE;
typedef int (*Exchange)(const BYTE *, BYTE *);
enum {INVALID_HANDLE_VALUE=-1,REPORT_BYTES=91,ARG_BYTES=80};
static int activePid;
static BYTE rx[91];
static Exchange send_frame;
static int findKnownRazerDevice(int pid) { return pid==0xa5 || pid==0xbe; }
static int set_mock(HANDLE h,BYTE *p,int n) {
    if(h!=1 || n!=91 || !send_frame) return 0;
    memset(rx,0,sizeof(rx));
    return send_frame(p,rx);
}
static int get_mock(HANDLE h,BYTE *p,int n) {
    if(h!=1 || n!=91) return 0;
    memcpy(p,rx,91);
    return 1;
}
static const struct {
    int (*set)(HANDLE,BYTE*,int);
    int (*get)(HANDLE,BYTE*,int);
} api={set_mock,get_mock};
static void Sleep(int unused){(void)unused;}
/* TRANSPORT_SLICE */
static int command(int cls,int cmd,BYTE *args,int n,BYTE *out) {
    int status=-1;
    return exchangeStatus(1,31,cls,cmd,args,n,out,&status);
}
/* SETTINGS_SLICE */
__declspec(dllexport) int offline_io(Exchange fn,int model,int op,int bank,int reg,int val) {
    int result=-1;
    if(send_frame || !fn || !findKnownRazerDevice(model) || (op!=1 && op!=2) ||
       (unsigned)bank>255 || (unsigned)reg>127 || (unsigned)val>255 || (op==2 && val)) return -1;
    send_frame=fn;
    activePid=model;
    int ok=spi(op,bank,reg,val,&result);
    send_frame=0;
    if(!ok || (op==1 && result!=val)) return -1;
    return result;
}
