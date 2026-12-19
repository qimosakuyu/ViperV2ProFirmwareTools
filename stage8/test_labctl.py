"""Acceptance test for explicit initialization scope and cross-process replay."""
import json,subprocess,sys,tempfile
from pathlib import Path
from labctl import make,check,history,save,native_driver,require,HERE

def reject(fn,reason):
    try: fn()
    except ValueError as exc:
        require(reason in str(exc),str(exc))
        return
    raise AssertionError('unexpected acceptance: '+reason)

def cli(*args,ok=True):
    result=subprocess.run([sys.executable,'-E','-B','-X','utf8',str(HERE/'labctl.py'),*map(str,args)],
                          capture_output=True,timeout=45)
    require((result.returncode==0)==ok,result.stderr.decode('utf8'))
    if ok: return json.loads(result.stdout)
    require(b'OFFLINE ONLY / STOP:' in result.stderr and not result.stdout,'unclear failure')

def main():
    cases=[('v2','standard',{'surface':3}),('v2','single-0742',{'timing':2}),
           ('v2','optional-table',{'timing':1,'surface':3}),
           ('dav4','standard',{'timing':12,'surface':3,'mode44':2})]
    with tempfile.TemporaryDirectory(dir=HERE) as tmp,native_driver() as d:
        for v in ('result','tuned'):
            for m,scope,donors in cases:
                obj=make(m,v,donors,scope)
                saved=save(m,v,scope,obj,Path(tmp),d)
                path=Path(saved.pop('snapshot'))
                require(cli(m,'--variant',v,'--scope',scope,'--restore',path)==saved,
                        'fresh process mismatch')
                require(not saved['hardware_confirmed'] and saved['simulator_only'] and
                        saved['selected']==obj['fields'],'misleading report')
                if scope=='optional-table':
                    cli(m,'--variant',v,'--restore',path,ok=False)
                    reject(lambda:check(m,v,'standard',obj),'context mismatch')
                    reject(lambda:check(m,v,'standard',{**obj,'scope':'standard'}),'not enabled')
                    reject(lambda:check(m,v,'standard',{k:x for k,x in obj.items() if k!='scope'}),
                           'context mismatch')
                if scope=='single-0742':
                    require(not saved['v3_byte_matches'] and set(saved['selected'])=={'07:42'},
                            'incomplete FPS was labelled')
                reject(lambda:check(m,v,scope,{**obj,'fields':{}}),'identity')
                reject(lambda:check(m,v,scope,{**obj,'guard':'0'*64}),'identity')
                reject(lambda:check(m,v,scope,{**obj,'extra':'on'}),'identity')
                print(m,v,scope,'PASS independent restore',saved['fields'],'fields',flush=True)
        cli('v2','--group','timing:2',ok=False)
        cli('v2','--group','surface:1','--group','surface:2',ok=False)
        cli('dav4','--scope','optional-table','--group','timing:2',ok=False)
        require(len(list(Path(tmp).glob('*.json')))==8,'unexpected number of snapshots')
    print('PASS explicit scope only, negative controls, no implicit enabling')

if __name__=='__main__':main()
