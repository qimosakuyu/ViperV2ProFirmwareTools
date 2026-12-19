"""One fresh integrated run per distinct group projection, not one per donor label."""
import json,sys
from collections import Counter
from labctl import index,make,profile,run,native_driver,require,describe

def sweep(m,v):
    entries=index(m,v)['entries']
    counts=Counter()
    seen=set()
    with native_driver() as d:
        for candidate in entries:
            donors=candidate['donors']
            optional=m=='v2' and 'timing' in donors
            scope='optional-table' if optional else 'standard'
            item=make(m,v,donors,scope)
            sig=tuple(sorted(item['fields'].items()))
            require(sig not in seen,'not unique')
            seen.add(sig)
            require(describe(item)['kind']==candidate['kind'],'wrong label')
            result=run(m,v,profile(m,v,donors),d,optional)
            require(result['fields']==len(sig) and not result['hardware_confirmed'],'wrong scope')
            counts['cases']+=1
            counts[scope]+=1
            counts['modes']+=result['modes']
            counts['data_writes']+=result['completed']
            counts['skipped_matching']+=result['unchanged']
    require(len(seen)==index(m,v)['summary']['all']['unique'],'missing case')
    print(json.dumps(dict(model=m,variant=v,simulator=True,**counts)),flush=True)

if __name__=='__main__':
    if len(sys.argv)==3: sweep(*sys.argv[1:])
    else:
        for m in ('v2','dav4'):
            for v in ('result','tuned'): sweep(m,v)
