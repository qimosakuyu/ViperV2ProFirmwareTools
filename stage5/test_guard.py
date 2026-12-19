"""Feed real ARM helper observations to the gate; consult fixture truth only in tests."""
from guard import PIN,keys,reference,anchors,board,Bus,check,require

def run(m,v):
    guard=anchors(m,v)
    allowed=[k for k in keys(m) if guard[k[0]]]
    require(len(allowed)==(1 if m=='v2' else 9),'unexpected observable coverage')
    trials=0
    for mode,table in enumerate(reference(m,v)):
        for key in keys(m):
            page,r=key
            value=next(table[key]^bit for bit in (1,2) if table[key]^bit!=table.get((0,r)))
            fields={f'{page:02X}:{r:02X}':value}
            def trial(kind):
                b=board(m,v,mode)
                initial=b.data.copy()
                b.fault_mode=kind
                if kind=='unready':
                    b.byte(b.flag,int(b.v2))
                elif kind=='timeout':
                    b.delay=102
                elif kind=='drift':
                    b.data[key]^=2
                elif kind=='spoof':
                    # Counterexample: the target page drifts AFTER the last check.
                    # All data and witness bytes can alias. This is not a device claim.
                    base_event=b.event
                    def event(reg,val=None):
                        if reg==r and val is not None:
                            b.page=0
                            base_event(reg,val)
                            b.page=page
                            b.data[key]=val  # independent writer masks the lost write
                            return
                        return base_event(reg,val)
                    b.event=event
                io=Bus(b)
                result=check(io,m,v,mode,fields)
                return b,initial,result,io
            b,old,result,io=trial('none')
            if key not in allowed:
                require(result['status']=='no-distinct-anchor' and not io.w.records and
                        b.data==old,'unobservable must not write')
                continue
            require(result==dict(status='consistent-not-proven',writes=1,attempts=1) and b.page==0 and
                    b.data=={**old,key:value},'normal observation')
            for kind,reason in [('alias','target-page-mismatch'),('transient','target-page-mismatch'),
                                ('unready','completion-missing'),('drift','baseline-drift')]:
                b,old,res,io=trial(kind)
                require(res['status']==reason and res['retire'] and res['writes']==0 and
                        not any(row[1] is not None and row[0]!=127 for row in io.w.records),
                        f'{kind}: {res}')
                if kind!='drift': require(b.data==old,'unexpected data modification')
            if m=='dav4':
                b,old,res,io=trial('timeout')
                require(res['status']=='completion-missing' and len(io.w.records)==1
                        and b.pending and b.data==old,'timeout retried')
            else:
                for mid_write in (False,True):
                    b=board(m,v,mode)
                    b.stalled=not mid_write
                    saved=b.event
                    def stall(reg,val=None):
                        observed=saved(reg,val)
                        if reg==r and val is not None: b.stalled=True
                        return observed
                    b.event=stall
                    res=check(Bus(b),m,v,mode,fields)
                    require(res==dict(status='simulation-budget-exhausted',writes=0,
                            attempts=int(mid_write),retire=True) and b.pending and
                            b.data[key]==(value if mid_write else table[key]),'V2 stalled before ACK')
            b,old,res,io=trial('spoof')
            require(res['status']=='consistent-not-proven' and b.data[0,r]==value and
                    old.get((0,r))!=value,'must not call this confirmed')
            trials+=1
        # Drop the restore immediately after the candidate data write.
        page,r=allowed[0]
        b=board(m,v,mode)
        old_event=b.event
        def skip_restore(reg,val=None):
            if reg==127 and val==0 and b.restores==1:
                return
            return old_event(reg,val)
        b.event=skip_restore
        res=check(Bus(b),m,v,mode,{f'{page:02X}:{r:02X}':table[page,r]^1})
        require(res==dict(status='default-page-mismatch',writes=1,attempts=1,retire=True) and
                b.page==page,'lost restore not detected')
    print(m,v,'PASS',trials,'anchored mode/field pairs;',len(reference(m,v)),
          'lost restores;',len(keys(m))-len(allowed),'fields withheld',flush=True)

if __name__=='__main__':
    for m,v in PIN: run(m,v)
