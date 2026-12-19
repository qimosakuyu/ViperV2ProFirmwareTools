"""V2 diagnostic only: evaluate missing page-zero evidence, never infer unknown=0.
The sweep supplies synthetic initial bytes explicitly. It publishes NO configuration.
"""
from guard import board,reference,keys,Bus,require,anchors
import json

def candidates(v):
    modes=reference('v2',v)
    return {page:sorted(r for p,r in modes[0] if p==page and (page,r) not in keys('v2')
                    and all((page,r) in t and (0,r) not in t for t in modes))
            for page,known in anchors('v2',v).items() if not known}

def sample(io,regs):
    return tuple(io.op(r) for r in regs)

def diagnostic(io,page,regs,expected):
    """A/B/A with a second pass. Model must start on page 0; no payload writes."""
    first=sample(io,regs)
    if first==expected:
        return 'ambiguous'
    for _ in range(2):
        io.op(127,page)
        observed=sample(io,regs)
        io.op(127,0)
        if sample(io,regs)!=first:
            return 'baseline-changed'
        if observed!=expected:
            return 'target-mismatch'
    return 'conditional-only'

def run(v,mode):
    m='v2'
    t=reference(m,v)[mode]
    rows=[]
    for page,regs in candidates(v).items():
        require(regs==({6:[107,122],7:[67]}[page]),'unexpected control candidates')
        expected=tuple(t[page,r] for r in regs)
        def scenario(alias,fault):
            b=board(m,v,mode)
            b.data.update({(0,r):x for r,x in zip(regs,alias,strict=True)})
            b.fault_mode=fault
            old=b.data.copy()
            io=Bus(b)
            result=diagnostic(io,page,regs,expected)
            require(io.attempted==0 and b.data==old and b.page==0,'diagnostic data write')
            return result
        require(scenario(expected,'none')==scenario(expected,'alias')=='ambiguous',
                'equal pages misidentified')
        for idx in range(len(regs)):
            split=list(expected)
            split[idx]^=1
            require(scenario(split,'none')=='conditional-only' and
                    scenario(split,'alias')==scenario(split,'transient')=='target-mismatch',
                    'distinct page decision')
        # Sweep all synthesized default values for a single register, holding the
        # others equal. This does not claim independent real-world probabilities.
        if mode==0 and v=='result':
            for idx in range(len(regs)):
                b=board(m,v,mode)
                io=Bus(b)
                for val in range(256):
                    for j,r in enumerate(regs):
                        b.data[0,r]=val if j==idx else expected[j]
                    result=diagnostic(io,page,regs,expected)
                    require(result==('ambiguous' if val==expected[idx] else 'conditional-only')
                            and io.attempted==0 and b.page==0,'alias sweep')
        rows.append(dict(page=f'{page:02X}',registers=[f'{r:02X}' for r in regs],
                         stock_bytes=list(expected),alias='ambiguous',different='conditional-only'))
    return rows

if __name__=='__main__':
    data={v:[run(v,i) for i in range(4)] for v in ('result','tuned')}
    print(json.dumps(dict(scope='synthetic alias diagnostic; no sensor payload writes',
        default_alias_sweep='result mode 0: 3 registers x 256 byte values',data=data),indent=2))
