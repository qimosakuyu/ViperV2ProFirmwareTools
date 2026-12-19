"""S8 simulator. No USB transport. Snapshots cannot enable optional initialization."""
import argparse,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
sys.path[:0]=[str(ROOT/'stage7'),str(ROOT/'stage6')]
from integrated import native_driver,compile_guard,digest,run,reference,require
from codec.current import PINS
from console import profile,validate,PID,PIN,choices,groups
from store import publish,load
from lab import unique

def index(m,v):
    body=(ROOT/'stage7/semantics/index.json').read_bytes()
    require(digest(body)=='5037c4d5e458d204eef83fa3ae09c8a8c0fe8e1b28d239fd934de345dc6ee03c',
            'catalog drift')
    return next(d for d in json.loads(body) if (d['model'],d['variant'])==(m,v))

def make(m,v,donors,scope):
    require(scope in ('standard','single-0742','optional-table'),'invalid scope')
    require(scope=='standard' or m=='v2','only V2 has this scope')
    if scope=='single-0742':
        require(type(donors) is dict and set(donors)=={'timing'},'07:42 requires one timing donor')
    if m=='v2' and scope=='standard':
        require(type(donors) is dict and 'timing' not in donors,
                'V2 timing requires 06-page evidence; not enabled by default')
    if scope=='optional-table':
        require(type(donors) is dict and 'timing' in donors,'optional branch unnecessary')
    p=profile(m,v,donors)
    applied=({'07:42':p['fields']['07:42']} if scope=='single-0742' else p['fields'])
    return dict(format='s8-lab-1',model=m,variant=v,scope=scope,donors=donors,fields=applied,
                pid=PID[m],image=PIN[m,v],guard=digest(compile_guard()),codec=dict(PINS))

def check(m,v,scope,obj):
    require(type(obj) is dict and obj.get('scope')==scope and obj.get('model')==m and
            obj.get('variant')==v,'snapshot context mismatch; never switch from file')
    require(obj==make(m,v,obj.get('donors'),scope),'snapshot identity or fields changed')

def describe(item):
    m,v=item['model'],item['variant']
    catalog=index(m,v)
    values={tuple(int(x,16) for x in k.split(':')):val for k,val in item['fields'].items()}
    def matches(variant):
        return [i for i,t in enumerate(reference(m,variant))
                if all(t[k]==val for k,val in values.items())]
    stock=matches('result')
    current=matches(v)
    labels={}
    if item['scope']!='single-0742':
        for group in item['donors']:
            keys=groups(m)[group]
            code=bytes(item['fields'][k] for k in keys).hex().upper()
            labels[group]=catalog['groups'][group]['choices'][code]['v3']
    return dict(physical_confirmation=False,scope=item['scope'],selected=item['fields'],
                v3_byte_matches=labels,original_modes_matching_selection=stock,
                kind='stock-projection' if stock else 'tuned-only' if current else 'mixed')

def verify_twice(m,v,scope,obj,driver):
    check(m,v,scope,obj)
    p=profile(m,v,obj['donors'])
    def trial():
        return run(m,v,p,driver,conditional=scope=='optional-table',only_0742=scope=='single-0742')
    result=trial()
    require(result==trial(),'unstable fresh board')
    require(result['fields']==len(obj['fields']),'selection drift')
    return {**describe(obj),**result,'scope':scope,'simulator_only':True}

def history(m,v,scope,path,driver):
    obj=load(path,lambda x:check(m,v,scope,x))
    return verify_twice(m,v,scope,obj,driver)

def save(m,v,scope,item,folder,driver):
    results=[]
    def verify(obj):
        results.append(verify_twice(m,v,scope,obj,driver))
    path=publish(folder,item,verify)
    require(load(path,lambda obj:check(m,v,scope,obj))==item,'disk readback failed')
    return {**results[0],'snapshot':str(path)}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('model',choices=PID)
    parser.add_argument('--variant',choices=['result','tuned'],default='result')
    parser.add_argument('--scope',choices=['standard','single-0742','optional-table'],default='standard')
    cmd=parser.add_mutually_exclusive_group(required=True)
    cmd.add_argument('--list',action='store_true')
    cmd.add_argument('--group',action='append',metavar='NAME:MODE')
    cmd.add_argument('--profile',type=Path,help='stage 3/4 JSON; validates against its original image')
    cmd.add_argument('--restore',type=Path)
    parser.add_argument('--save-in',type=Path)
    a=parser.parse_args()
    m,v,scope=a.model,a.variant,a.scope
    if a.save_in and (a.list or a.restore): parser.error('save requires new selection')
    if a.list:
        if scope!='standard': parser.error('--list shows all source rows without activating a scope')
        print(json.dumps(dict(source_modes=choices(m,v),group_names=list(groups(m)),
              v3_byte_matches=index(m,v)['indices'],
              standard_groups=['surface'] if m=='v2' else list(groups(m)),
              simulation_only=True),indent=2))
        return
    if not a.restore:
        if a.profile:
            with a.profile.open('rb') as f: raw=f.read(8193)
            require(0<len(raw)<=8192,'invalid source size')
            p=json.loads(raw.decode('utf8'),object_pairs_hook=unique)
            validate(m,v,p)
            donors=p['donors']
        else:
            donors={}
            for token in a.group:
                name,sep,n=token.partition(':')
                require(sep and name not in donors and n.isascii() and n.isdecimal(),'bad or duplicate group')
                donors[name]=int(n)
        item=make(m,v,donors,scope)
    with native_driver() as driver:
        if a.restore: result=history(m,v,scope,a.restore,driver)
        elif a.save_in: result=save(m,v,scope,item,a.save_in,driver)
        else: result=verify_twice(m,v,scope,item,driver)
    print(json.dumps(result,indent=2,ensure_ascii=False))

if __name__=='__main__':
    try: main()
    except (ValueError,OSError,RuntimeError,RecursionError) as e:
        raise SystemExit('OFFLINE ONLY / STOP: '+str(e))
