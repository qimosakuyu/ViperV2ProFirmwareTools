"""Controller-facing fault experiments. Fixture truth is inspected only by tests."""
from integrated import (Bench,ROWS,reference,rows,native_driver,run,require,
                        UC_HOOK_CODE,compile_guard,digest)
from console import profile,groups
from lab import DEFAULT
from integration import routes

def stop(lab,fn,expected=None):
    try: fn()
    except ValueError as exc:
        if expected: require(expected in str(exc),str(exc))
    else: raise AssertionError('failure not detected')
    require(lab.dead and lab.c.blocked,'not retired')
    before=lab.tries,lab.checks,lab.c.seq
    try: lab.switch(0)
    except ValueError as exc: require('retired' in str(exc),'not stopped')
    else: raise AssertionError('retired board reused')
    require(before==(lab.tries,lab.checks,lab.c.seq),'retried retired board')

def exercise(m,v,d):
    def new(enable=False):
        a=Bench(m,v,d,enable)
        def forbidden(*_): raise AssertionError('legacy proof called')
        a.b.u.hook_add(UC_HOOK_CODE,forbidden,begin=a.b.proof,end=a.b.proof)
        a.switch(0)
        return a
    allfields=profile(m,v,dict.fromkeys(groups(m),1))
    if m=='v2':
        for stale in [False,True]:
            a=new()
            if stale: a.b.data[0,122]=1
            require(sum(a.supported(k) for k in a.b.keys)==2,'conditional feature inferred')
            stop(a,lambda:a.apply(allfields),'missing independent')
            require(a.tries==a.c.seq==0,'partial profile escaped')
        a=new(True)
        for i in range(4):
            conflicted={**a.init,'00:7A':reference(m,v)[i][6,122]}
            t=rows(m,v,i,a.b.keys,conflicted)
            require(all(t[j*16]==0 for j,k in enumerate(a.b.keys) if k[0]==6),'equal guards accepted')
        a.apply(allfields)
        a.b.data.pop((0,122))
        start=a.tries
        stop(a,a.wake)
        require(a.tries==start,'missing optional anchor: partial wake')
        partial=profile(m,v,{'timing':2})
        one=run(m,v,partial,d,False,True)
        require(one['fields']==1 and one['attempts']>0,'V2 07:42')
    a=new(m=='v2')
    a.apply(allfields)
    limits=DEFAULT[m] if v=='result' else ([6400] if m=='v2' else [3200,12000])
    n=hits=0
    for spec in routes(m,limits):
        i=spec[1]
        for yaxis in (False,True):
            for cached in (False,True):
                if cached:
                    for k,x in a.selected.items(): a.b.data[k]=x^255
                prev=a.tries
                a.once(a._route,i,spec,yaxis,cached)
                if cached:
                    require(a.tries-prev==len(a.selected),'cache did not restore lost values')
                require(all(a.b.data[k]==x for k,x in a.selected.items()),'incorrect simulated value')
                n+=1
                hits+=int(cached)
    a.wake()
    require(a.tries==a.completed and a.b.page==0,'write count or page')
    for previous in range(len(reference(m,v))):
        for following in range(len(reference(m,v))):
            a.switch(previous)
            a.switch(following)
            if m=='dav4':
                require(a.b.data[0,64]==a.default40,'history-dependent default drift')
    # Only touch surface. It has a different value in mode 3, and is guarded on both models.
    donor=3
    p=profile(m,v,{'surface':donor})
    key=(12,77)
    require(p['fields']['0C:4D']!=reference(m,v)[0][key],'bad control')
    for kind in ('alias','no-op','restore','redirect','after','completion','stale','torn'):
        a=new()
        b=a.b
        before=b.data.copy()
        orig=b.event
        def intercept(reg,val=None):
            if kind=='alias' and reg==127 and val==12: return
            if kind=='restore' and reg==127 and val==0 and a.tries: return
            if val is not None and reg==77 and a.tries:
                if kind in ('redirect','no-op'):
                    page=b.page
                    b.page=0
                    orig(reg,val)
                    b.page=page
                    return
                if kind=='after':
                    orig(reg,val)
                    b.page=0
                    return
                if kind=='completion' and b.v2:
                    orig(reg,val)
                    b.stalled=True
                    return
            return orig(reg,val)
        b.event=intercept
        if kind=='no-op':
            a.apply(profile(m,v,{'surface':0}))
            require(a.tries==0 and b.data==before,'redundant write changed unrelated page')
            continue
        if kind=='completion' and not b.v2: b.delay=102
        if kind in ('stale','torn'):
            a.apply(p)
            if kind=='stale':
                r=81 if m=='v2' else 68
                b.data[12,r]^=1
                stop(a,a.wake)
            else:
                b.byte(ROWS+16*b.keys.index(key),0)
                stop(a,a.verify,'guard table drift')
            continue
        stop(a,lambda:a.apply(p))
        if kind=='alias': require(a.tries==0 and b.data==before,'wrote after alias')
        if kind=='redirect':
            require(b.data[key]==before[key] and b.data[0,77]==p['fields']['0C:4D'],
                    'fault not injected')
        if kind=='completion':
            require(b.pending and a.completed==0 and a.tries==int(b.v2),'unconfirmed write')
            if b.v2: require(b.data[key]==p['fields']['0C:4D'],'lost interrupt did not follow write')
    # Failure after C submission but before receipt. No blind retransmission.
    a=new()
    old=a.c._exchange
    def lose(frame):
        if frame[9]==1: a.c.loss='reset'
        return old(frame)
    a.c._exchange=lose
    stop(a,lambda:a.apply(p),'stale/absent receipt')
    require(a.tries==1,'reissued after lost receipt')
    print(m,v,'PASS',n,'routes',hits,'cache hits;',len(reference(m,v))**2,
          'ordered pairs; no-op/alias/restore/redirect/after/'
          'completion/wake drift/row drift/lost receipt',flush=True)

if __name__=='__main__':
    print('guard',len(compile_guard()),digest(compile_guard()),flush=True)
    with native_driver() as driver:
        for model in ('v2','dav4'):
            for variant in ('result','tuned'): exercise(model,variant,driver)
