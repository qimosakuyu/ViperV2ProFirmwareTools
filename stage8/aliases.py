"""Wrong-page negative controls, and an explicit limit of any finite fingerprint.
No device. The alias is an emulated data table, not an assumed sensor page.
"""
import json
from labctl import native_driver,require,reference
from integrated import Bench

def attempt(d,m,v,mode,key,same):
    a=Bench(m,v,d,m=='v2')
    a.switch(mode)
    b=a.b
    s=16*b.keys.index(key)
    row=a.expected_rows[s:s+16]
    require(row[0]>0,'no evidence')
    # Deliberately synthesize a page that is indistinguishable at every checked byte.
    fake=62
    require(not any(p==fake for p,r in b.data),'fixture page collision')
    for j in range(row[0]):
        b.data[fake,row[4+3*j]]=row[6+3*j]
    b.data[fake,key[1]]=b.data[key]
    if not same: b.data[fake,row[4]]^=1
    before=b.data.copy()
    orig=b.event
    def alias(reg,val=None):
        return orig(reg,fake if reg==127 and val==key[0] else val)
    b.event=alias
    try:
        observed=a.once(a._read,key)
    except ValueError as e:
        require(not same and a.dead and a.c.history[-1][2]==-12,'unexpected error '+str(e))
    else:
        require(same and observed==before[key] and not a.dead,'wrong-page mismatch not detected')
    require(a.tries==0 and b.data==before and b.page==0,'negative read control changed data')

def run(d,m,v):
    known_diff=unknown=aliased=cases=0
    for mode in range(len(reference(m,v))):
        a=Bench(m,v,d,m=='v2')
        a.switch(mode)
        fields=a.b.data
        pages=sorted(set(p for p,r in fields))
        for p in sorted(set(k[0] for k in a.b.keys)):
            i=next(i for i,k in enumerate(a.b.keys) if k[0]==p)
            row=a.expected_rows[16*i:16*i+16]
            guard={row[4+3*j]:row[6+3*j] for j in range(row[0])}
            for other in pages:
                if p==other: continue
                if any((other,r) in fields and fields[other,r]!=x for r,x in guard.items()):
                    known_diff+=1
                elif all((other,r) in fields for r in guard):
                    aliased+=1
                else:
                    unknown+=1
            for same in (False,True):
                attempt(d,m,v,mode,a.b.keys[i],same)
            cases+=1
    return dict(model=m,variant=v,v2_optional=m=='v2',known_different=known_diff,
                known_equal=aliased,incomplete=unknown,one_byte_wrong_rejected=cases,
                synthetic_same_indistinguishable=cases,physical_confirmation=False)

if __name__=='__main__':
    with native_driver() as driver:
        for model in ('v2','dav4'):
            for variant in ('result','tuned'):
                print(json.dumps(run(driver,model,variant)),flush=True)
