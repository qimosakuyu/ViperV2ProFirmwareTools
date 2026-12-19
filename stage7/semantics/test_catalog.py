"""Enumerate every optional group and independently count equal field vectors."""
from collections import Counter
from itertools import product
import json
from catalog import HERE, PIN, build, describe, groups, choices, require, _classifier


def vector(m, options, selection):
    return {k: x for g, i in selection.items()
            for k, x in zip(groups(m)[g], bytes.fromhex(options[i][g]), strict=True)}


def run(m, v, stored):
    data=build(m,v)
    require(data==stored, 'index drift')
    if v=='result':
        original=json.loads((HERE.parents[1]/'stage4'/(m+'-indices.json')).read_bytes())
        require(original['indices']==data['indices'],'V3 index regression')
    options=choices(m,v)
    stock=choices(m,'result')
    current=[vector(m,options,dict.fromkeys(groups(m),i)) for i in range(len(options))]
    native=[vector(m,stock,dict.fromkeys(groups(m),i)) for i in range(len(stock))]
    counts=Counter()
    mapped={}
    for nums in product([None,*range(len(options))], repeat=len(groups(m))):
        donors={g:i for g,i in zip(groups(m),nums) if i is not None}
        if not donors:
            continue
        fields=vector(m,options,donors)
        sig=tuple(sorted(fields.items()))
        row=describe(m,v,donors)
        require(vector(m,options,row['donors'])==fields, 'byte mismatch')
        require(mapped.setdefault(sig,row)==row, 'inconsistent canonical donor')
        counts[sig]+=1
    require(len(mapped)==len(data['entries']) and all(row in data['entries'] for row in mapped.values()),
            'missing or surplus rows')
    _, classified=_classifier.classify([dict(sig) for sig in mapped])
    for (sig,row),result in zip(mapped.items(),classified,strict=True):
        fields=dict(sig)
        require(counts[sig]==row['sources'],'donor count')
        require(row['preview_only']==(m=='v2' and 'timing' in row['donors']),'stage5 gate drift')
        matches=[i for i,w in enumerate(native) if fields.items() <= w.items()]
        local=[i for i,w in enumerate(current) if fields.items() <= w.items()]
        require(row['stock_modes']==matches and row['image_modes']==local,'projection differs')
        expected=[i for i,w in enumerate(current) if (w|fields) in native]
        require(row['stock_vector_at']==expected,'unselected group misclassified')
        labels=[f'{name}:{result[name]}' for name in ('fps','landing')
                if result[name] is not None and result[name]>=0]
        require(row['v3']==labels and row['named']==(len(labels)==len(row['donors'])),
                'C preset classifier mismatch')
    for invalid in ({},{'bogus':0},{'timing':True},{'timing':-1},{'surface':len(current)}):
        try:
            describe(m,v,invalid)
        except ValueError:
            continue
        raise AssertionError('accepted '+repr(invalid))
    print(m,v,'PASS',sum(counts.values()),'selections;',len(counts),'unique;',
          sum(row['named'] for row in mapped.values()),'V3 named; 5 rejected')


if __name__=='__main__':
    items=json.loads((HERE/'index.json').read_bytes())
    for pair,item in zip(PIN,items,strict=True):
        run(*pair,item)
    require(describe('dav4','result',{'timing':12,'surface':3})['kind']=='mixed',
            'mixed labeled as stock')
    require(describe('dav4','result',{'timing':1,'surface':4})['stock_modes']==[3],
            'equal bytes incorrectly treated as mixed')
    require(describe('v2','tuned',{'timing':2,'surface':2})['kind']=='tuned-only',
            'tuned labeled as stock')
