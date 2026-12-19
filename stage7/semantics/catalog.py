"""Lossless index of offline overlays. A matching V3 index is a byte match only."""
import argparse
import importlib.util
import json
import sys
from functools import lru_cache
from itertools import product
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'stage5'))
from guard import PIN, anchors, board, pair, reference
from console import choices
from tables import groups, require

# Reuse the original classifier, but confine its temporary compiler output to our directory.
_spec = importlib.util.spec_from_file_location('_s7_classifier', ROOT / 'stage4/presets.py')
_classifier = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_classifier)
_classifier.HERE = HERE


def observed(m, v):
    rows = []
    for i, expected in enumerate(choices(m, v)):
        b = board(m, v, i)
        final = {f'{p:02X}:{r:02X}': val for op, p, r, val in b.trace
                 if op == 'write' and r != 127}
        for name, keys in groups(m).items():
            require(bytes(final[k] for k in keys) == bytes.fromhex(expected[name]),
                    'ARM mode differs from source profile')
        rows.append(final)
    return rows


def options(m, v, rows, spec, labels):
    result = {}
    allowed = {group: label for label, group in _classifier.ALLOW.items()}
    for group, keys in groups(m).items():
        mapping = {}
        label = allowed.get(group)
        for mode, row in enumerate(rows):
            code = bytes(row[k] for k in keys).hex().upper()
            index = labels[mode].get(label)
            token = None
            if index is not None and index >= 0 and spec[label].keys() <= set(keys):
                token = label + ':' + str(index)
            item = mapping.setdefault(code, dict(donors=[], v3=token))
            require(item['v3'] == token, 'same bytes classified inconsistently')
            item['donors'].append(mode)
        missing = sorted({pair(k)[0] for k in keys if not anchors(m, v)[pair(k)[0]]})
        result[group] = dict(keys=list(keys), choices=mapping, missing_pages=missing)
    return result


def combinations(m, opts, rows):
    """Each optional group is absent or chooses one exact byte string."""
    stock = reference(m, 'result')
    keys = [k for g in groups(m).values() for k in g]
    stock_vectors = {tuple(t[pair(k)] for k in keys) for t in stock}
    for codes in product(*[[None, *sorted(x['choices'])] for x in opts.values()]):
        selected = {g: c for g, c in zip(opts, codes, strict=True) if c is not None}
        if not selected:
            continue
        values, sets, labels = {}, {}, []
        count = 1
        for g, code in selected.items():
            item = opts[g]['choices'][code]
            values.update(zip(opts[g]['keys'], bytes.fromhex(code), strict=True))
            sets[g] = set(item['donors'])
            count *= len(sets[g])
            if item['v3']:
                labels.append(item['v3'])
        common = sorted(set.intersection(*sets.values()))
        donors = {g: common[0] if common else min(pool) for g, pool in sets.items()}
        matches = [i for i, t in enumerate(stock)
                   if all(t[pair(k)] == val for k, val in values.items())]
        kind = 'stock-projection' if matches else 'tuned-only' if common else 'mixed'
        native_at = [i for i, row in enumerate(rows)
                     if tuple(values.get(k, row[k]) for k in keys) in stock_vectors]
        yield dict(donors=donors, sources=count, v3=labels, named=len(labels)==len(selected),
                   preview_only=any(opts[g]['missing_pages'] for g in selected),
                   kind=kind, stock_modes=matches, image_modes=common, stock_vector_at=native_at)


def stats(items, modes):
    return dict(selections=sum(x['sources'] for x in items), unique=len(items),
                preview_only=sum(x['preview_only'] for x in items),
                stock_projection=sum(x['kind']=='stock-projection' for x in items),
                tuned_only=sum(x['kind']=='tuned-only' for x in items),
                mixed=sum(x['kind']=='mixed' for x in items),
                all_modes_stock_vector=sum(len(x['stock_vector_at'])==modes for x in items))


@lru_cache(maxsize=4)
def _build(m, v):
    require((m,v) in PIN, 'unknown model/variant')
    rows = observed(m,v)
    spec, labels = _classifier.classify(rows)
    opts = options(m, v, rows, spec, labels)
    entries = list(combinations(m, opts, rows))
    summary = {name: stats(items,len(rows)) for name, items in [
        ('all',entries),
        ('all_groups',[e for e in entries if len(e['donors'])==len(opts)]),
        ('v3_named',[e for e in entries if e['named']])]}
    return dict(model=m, variant=v, image=PIN[m,v], summary=summary,
                indices=labels, groups=opts, entries=entries)


def build(model, variant):
    """Return an independent copy; no index on disk is trusted as an input."""
    from copy import deepcopy
    return deepcopy(_build(model, variant))


def describe(model, variant, donors):
    """Resolve equivalent donor selections to their canonical record."""
    from copy import deepcopy
    data = _build(model, variant)
    require(type(donors) is dict and donors and donors.keys() <= data['groups'].keys()
            and all(type(x) is int and 0 <= x < len(data['indices']) for x in donors.values()),
            'invalid source selection')
    pools = {g: next(x['donors'] for x in data['groups'][g]['choices'].values()
                     if n in x['donors']) for g,n in donors.items()}
    return deepcopy(next(e for e in data['entries'] if e['donors'].keys()==pools.keys()
                         and all(n in pools[g] for g,n in e['donors'].items())))


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--emit',action='store_true',help='write new index.json, never overwrite')
    args=ap.parse_args()
    data=[build(m,v) for m,v in PIN]
    target=HERE/'index.json'
    content=(json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode('utf8')
    if args.emit:
        with target.open('xb') as f:
            f.write(content)
    require(target.read_bytes()==content,'catalog differs')
    for d in data:
        print(d['model'],d['variant'],d['summary'])


if __name__=='__main__':
    main()
