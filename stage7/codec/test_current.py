"""Compare legacy and current pure codecs over a fake 91-byte loopback."""
import ctypes as C
from functools import reduce
import importlib.util
from operator import xor
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from codec.current import ROOT,CALLBACK,PINS,DRIVER,native_driver,checked
from channel import SET,GET,PID,request,Channel
from test_channel import codec,framing,faults,profiles,all_routes,rejects
from tables import groups,require

LEGACY=Path(os.environ.get('S3_DRIVER',
    r'<SET_ENV_S3_DRIVER_PATH>'))

def legacy():
    spec=importlib.util.spec_from_file_location('old_codec7_reference',ROOT/'stage3/host.py')
    old=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    old.DRIVER=LEGACY
    checked(LEGACY/'settings.h','25ff544d045fd4c04e0e5016455aefed8731ea8106cb7ac249b46e823c1f324c')
    return old.native_driver()

def exercise(driver,pid,op,key,val,scenario):
    sent=[]
    @CALLBACK
    def cb(tx,rx):
        packet=C.string_at(tx,91)
        sent.append(packet)
        r=bytearray(packet)
        r[1]=2
        r[9]=0xaa
        r[12]=val
        if scenario=='drop':return 0
        if scenario=='busy' or (scenario=='once' and len(sent)==1):
            r[1],r[9]=3,0xbb
        if scenario=='short-busy':
            r[1],r[9],r[6]=3,0xbb,3
        if scenario=='standard-busy':r[1]=1
        if scenario=='oversize':r[6]=81
        if scenario=='echo':r[9]=op
        if scenario=='wrong-address':r[11]^=1
        if scenario=='wrong-value':r[12]^=1
        r[89]=reduce(xor,r[3:89],0) ^ int(scenario=='bad-xor')
        C.memmove(rx,bytes(r),91)
        return 1
    payload=val if op==SET else 0
    result=driver(cb,pid,op,*key,payload)
    count={'once':2,'busy':3}.get(scenario,1)
    require(sent==[request(op,*key,payload)]*count,(pid,key,scenario,len(sent)))
    expect=val if scenario in ('ok','once') else -1
    require(result==expect,(pid,key,scenario,result))
    return sent,result

def main():
    for n in PINS:
        rejects(lambda:checked(LEGACY/n,PINS[n]),'unapproved S7 input')
    with legacy() as old,native_driver() as current:
        for start,end in [('typedef struct { Byte bank','static int readFields('),
                          ('static int presetIndex(', 'static int presetRollbackFailed')]:
            def section(d):
                body=(d/'settings.c').read_text(encoding='utf8')
                return body[body.index(start):body.index(end,body.index(start))]
            require(section(DRIVER)==section(LEGACY),'V3 preset definitions changed')
        for folder in (DRIVER,LEGACY):
            require('#define FPS_PRESET_COUNT 8' in
                    (folder/'settings.h').read_text(encoding='utf8').splitlines(),'preset count')
        print('PASS V3 field tables, presetIndex and FPS_PRESET_COUNT=8 unchanged')
        for driver in (old,current): codec(driver)
        count=0
        for model,pid in PID.items():
            for addr in (k for group in groups(model).values() for k in group):
                key=tuple(int(x,16) for x in addr.split(':'))
                for op in (GET,SET):
                    for v in range(256):
                        args=pid,op,key,v,'ok'
                        require(exercise(old,*args)==exercise(current,*args),'packet drift')
                        count+=1
            for scenario in ['once','busy','short-busy','standard-busy','echo','wrong-address',
                             'wrong-value','bad-xor','drop','oversize']:
                args=pid,SET,(7,66),55,scenario
                require(exercise(old,*args)==exercise(current,*args),'retry drift')
        print('PASS',count,'paired GET/SET cases; 20 paired write controls; 3 old pins rejected')
        for m in PID:
            for v in ('result','tuned'):
                def new():return Channel(m,v,current)
                framing(new)
                faults(new)
                n=profiles(new,m,v)
                paths,hits=all_routes(new,m,v)
                print(m,v,'PASS',n,'profiles + subset;',paths,'routes;',hits,'special post hits')
    rejects(lambda:current(None,165,SET,7,66,55),'driver closed',RuntimeError)
    print('PASS closed wrapper; mock I/O only')

if __name__=='__main__':main()
