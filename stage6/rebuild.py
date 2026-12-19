"""Publish or replay a named host snapshot only in newly initialized simulators."""
import argparse,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'stage5'))
from guard import inspect,reference
from channel import Channel,QUERY,PID,PIN
from host import native_driver
from tables import require,groups
from console import validate as validate_fields,profile,experiment,read,route_to
from lab import unique
from store import publish,load

def validate(m,v,p):
    require(type(p) is dict and p.get('model')==m and p.get('variant')==v and
            p.get('pid')==PID[m] and p.get('image')==PIN[m,v],'snapshot identity mismatch')
    validate_fields(m,v,p)

def import_profile(path):
    with path.open('rb') as f: raw=f.read(8193)
    require(0<len(raw)<=8192,'invalid import size')
    try:
        return json.loads(raw.decode('utf8'),object_pairs_hook=unique)
    except RecursionError as exc:
        raise ValueError('profile too deeply nested') from exc

def trial(m,v,p,driver):
    validate(m,v,p)
    # Separate experiments, not a hardware transaction nor a single integrated bus.
    stages=[]
    for mode in range(len(reference(m,v))):
        gate=inspect(m,v,p,mode)
        require(gate['status']=='consistent-not-proven' and gate['writes']==len(p['fields']),
                f'mode {mode}: {gate}')
        stages.append(gate['status'])
    c=Channel(m,v,driver)
    require(c.b.call(QUERY)==3<<16 and not c.history,'nonempty startup state')
    receipt=experiment(c,v,p)
    for i,expected in enumerate(reference(m,v)):
        route_to(c,i)
        live=read(c)
        for key in c.b.keys:
            k='%02X:%02X'%key
            require(live[k]==p['fields'].get(k,expected[key]),'unexpected mode or adjacent field')
        require(c.control(QUERY)==receipt['active_mask'],'overlay changed')
    return dict(scope='host snapshot / simulator only',model=m,variant=v,
                guarded_modes=len(stages),replayed_modes=len(stages),
                active_mask=receipt['active_mask'],applied=receipt['applied'],
                simulated_wake=receipt['verified_after_simulated_wake'],
                page_check='consistent-not-proven',hardware_confirmed=False)

def exercise(m,v,p,driver):
    first=trial(m,v,p,driver)
    second=trial(m,v,p,driver)
    require(first==second,'fresh simulator mismatch')
    return first

def snapshot(m,v,p,driver,folder):
    evidence=[]
    def verify(candidate):
        evidence.append(exercise(m,v,candidate,driver))
    path=publish(folder,p,verify)
    require(load(path,lambda x:validate(m,v,x))==p,'saved profile mismatch')
    return path,evidence[0]

def restore(m,v,path,driver):
    p=load(path,lambda x:validate(m,v,x))
    return exercise(m,v,p,driver)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('model',choices=PID)
    ap.add_argument('--variant',choices=['result','tuned'],default='result')
    source=ap.add_mutually_exclusive_group(required=True)
    source.add_argument('--profile',type=Path)
    source.add_argument('--restore',type=Path)
    source.add_argument('--from-mode',type=int)
    ap.add_argument('--group',action='append',help='repeat for additional groups')
    ap.add_argument('--save-in',type=Path)
    args=ap.parse_args()
    m,v=args.model,args.variant
    if args.group and (args.from_mode is None or len(set(args.group))!=len(args.group)):
        ap.error('unique groups require --from-mode')
    if args.restore and args.save_in: ap.error('cannot publish on restore')
    if args.profile: p=import_profile(args.profile)
    elif not args.restore: p=profile(m,v,dict.fromkeys(args.group or groups(m),args.from_mode))
    with native_driver() as driver:
        if args.restore: result=restore(m,v,args.restore,driver)
        elif args.save_in:
            path,result=snapshot(m,v,p,driver,args.save_in)
            result['snapshot']=str(path)
        else: result=exercise(m,v,p,driver)
    print(json.dumps(result,ensure_ascii=False,indent=2))

if __name__=='__main__':
    try: main()
    except (OSError,ValueError,RuntimeError) as e:
        raise SystemExit('OFFLINE CHECK STOPPED: '+str(e))
