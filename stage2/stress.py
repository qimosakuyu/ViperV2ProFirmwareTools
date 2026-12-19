"""Independent, read-only fault matrix on the two already generated lab images."""
import json
from native import Board,HERE,STATE,MODE,SET,GET,WAKE,REPLAY,QUERY,CLEAR,words
from tables import require,digest
from integration import routes
from lab import DEFAULT

def stress(model,folder):
    image=(folder/(model+'.offline.bin')).read_bytes()
    report=json.loads((folder/(model+'.json')).read_text())
    require(digest(image)==report['sample_sha256'],'wrong sample')
    s=Board(model,image,report['parts'])
    n=len(s.keys)
    q,mode,mem,cache,after=next(routes(model,report.get('profile',{}).get('thresholds',DEFAULT[model])))
    for addr,val in mem.items():
        s.byte(addr,val)
    s.byte(cache,after)
    # Every subset: cached path, unexpected hardware state, caller asks for MODE only.
    for mask in range(1<<n):
        require(s.call(CLEAR)==0,'forget')
        for i in range(n):
            if mask>>i&1:
                require(s.call(SET,256*i+37+i)==0,'stage field')
        s.data={k:129+i for i,k in enumerate(s.keys)}
        before=s.data.copy()
        require(s.call(MODE,q)==0 and s.peek(cache)==after,'cache route')
        expected={k:37+i if mask>>i&1 else before[k] for i,k in enumerate(s.keys)}
        require(s.data==expected and s.page==0,'other fields polluted')
        writes=[(p,r,v) for op,p,r,v in s.trace if op=='write' and r!=127]
        require(writes==[(p,r,37+i) for i,(p,r) in enumerate(s.keys) if mask>>i&1],
                'wrong cached writes')
    # All meaningful bytes: active mask, target bytes, CRC and duplicated pending word.
    length=4+((n+3)&~3)+8
    saved=bytes(s.u.mem_read(STATE,length))
    bits=0
    for offset in [*range(4+n),*range(length-8,length)]:
        for bit in range(8):
            s.byte(STATE+offset,saved[offset]^(1<<bit))
            require(s.call(WAKE)==-2 and not s.trace,'corrupt context used bus')
            s.byte(STATE+offset,saved[offset])
            bits+=1
    # Separately evaluated CRC in Python, including the per-model initial seed.
    value=0x53543200+n
    for x in saved[:4+n]:
        value^=x
        for bit in range(8):
            value=(value>>1)^(0xedb88320 if value&1 else 0)
    require(words(value)==saved[-8:-4],'CRC mismatch')
    # Cache hit after a previous successful set; a new field physically changes,
    # but no ACK comes back. Never report the new target as committed.
    require(s.call(CLEAR)==0 and s.call(SET,22)==0,'setup')
    require(s.call(MODE,q)==0 and len(s.trace)==4,'cache did not skip')
    s.fault=('ack',s.keys[1])
    require(s.call(SET,256+33)==-5 and s.data[s.keys[1]]==33,'ACK negative control')
    require(s.call(QUERY)==0x20001,'wrong quarantine mask')
    s.fault=None
    for op in (CLEAR,GET,SET,REPLAY,MODE,WAKE):
        require(s.call(op)==-9 and not s.trace,'quarantine bypass')
    print(folder.name,model,'PASS',1<<n,'cached subsets;',bits,'single-bit corruptions; CRC and new-field ACK loss')

if __name__=='__main__':
    for folder in ('result','tuned'):
        for model in ('v2','dav4'):
            stress(model,HERE/folder)
