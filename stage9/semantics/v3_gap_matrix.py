"""Stage 9 V3 9-field parity gap matrix generator & auditor.
Programmatically cross-checks pinned RC5 settings.c V3 fields against V2 (7 fields),
DAV4 (9 fields), and stage7/semantics/index.json. Zero hardware claims.
"""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / 'stage9' / 'codec'), str(ROOT / 'stage3')]

from rc5 import DRIVER, PINS, checked
from tables import groups, require

INDEX_PIN = '5037c4d5e458d204eef83fa3ae09c8a8c0fe8e1b28d239fd934de345dc6ee03c'


def parse_v3_fields_from_rc5():
    raw = checked(DRIVER / 'settings.c', PINS['settings.c']).decode('utf8').replace('\r\n', '\n')
    block = raw[raw.index('typedef struct { Byte bank'):raw.index('static const Byte fpsValues')]
    defs = []
    for m in re.finditer(r'static const Field (\w+)\[\]\s*=\s*\{([^;]+)\};', block):
        group_name = m.group(1)
        entries = re.findall(r'\{\s*(\d+|0x[0-9a-fA-F]+)\s*,\s*(\d+|0x[0-9a-fA-F]+)\s*,\s*(\d+|0x[0-9a-fA-F]+)\s*\}', m.group(2))
        for b, r, mask in entries:
            bi, ri, mi = int(b, 0), int(r, 0), int(mask, 0)
            defs.append({
                'addr': f'{bi:02X}:{ri:02X}',
                'v3_group': group_name,
                'v3_mask': f'0x{mi:02X}',
            })
    require(len(defs) == 9, f'expected 9 V3 fields in RC5 settings.c, got {len(defs)}')
    return defs


def load_stage7_index():
    p = ROOT / 'stage7' / 'semantics' / 'index.json'
    body = p.read_bytes()
    require(sha256(body).hexdigest() == INDEX_PIN, 'stage7/semantics/index.json drift')
    return json.loads(body.decode('utf8'))


def build_matrix():
    v3_fields = parse_v3_fields_from_rc5()
    v3_addrs = {f['addr'] for f in v3_fields}

    v2_groups = groups('v2')
    dav4_groups = groups('dav4')
    v2_field_to_grp = {k: g for g, ks in v2_groups.items() for k in ks}
    dav4_field_to_grp = {k: g for g, ks in dav4_groups.items() for k in ks}

    require(len(v2_field_to_grp) == 7, 'V2 field count drift')
    require(len(dav4_field_to_grp) == 9, 'DAV4 field count drift')

    v2_default_anchored = {'07:42', '0C:4D'}
    v2_conditional_only = {'06:53', '06:62', '06:6D', '06:6E', '06:6F'}
    require(v2_default_anchored | v2_conditional_only == set(v2_field_to_grp), 'V2 anchor partition mismatch')

    rows = []
    for f in v3_fields:
        addr = f['addr']
        if addr in v2_field_to_grp:
            v2_status = 'default_anchored' if addr in v2_default_anchored else 'conditional_init_only'
            v2_note = f'group={v2_field_to_grp[addr]}; byte-address overlap only, hardware semantics unverified'
        elif addr == '05:44':
            v2_status = 'blocked_by_factory_tail'
            v2_note = 'V2 tail 0x390EE overwrites 05:44 back to 0x05; intentionally excluded'
        else:
            v2_status = 'absent'
            v2_note = 'not present in V2 4-table experimental field set'

        if addr in dav4_field_to_grp:
            dav4_status = 'default_anchored'
            dav4_note = f'group={dav4_field_to_grp[addr]}; byte-address overlap only, hardware semantics unverified'
        else:
            dav4_status = 'absent'
            dav4_note = 'not present in DAV4 14-table experimental field set'

        rows.append({
            'addr': addr,
            'v3_group': f['v3_group'],
            'v3_mask': f['v3_mask'],
            'v2_status': v2_status,
            'v2_note': v2_note,
            'dav4_status': dav4_status,
            'dav4_note': dav4_note,
            'physical_confirmed': False,
        })

    v2_extra = sorted(set(v2_field_to_grp) - v3_addrs)
    dav4_extra = sorted(set(dav4_field_to_grp) - v3_addrs)
    require(v2_extra == ['06:6D', '06:6E', '06:6F'], f'unexpected V2 extras: {v2_extra}')
    require(dav4_extra == ['06:6D', '06:6E', '06:6F'], f'unexpected DAV4 extras: {dav4_extra}')

    idx = load_stage7_index()
    coverage = {}
    for entry in idx:
        key = f"{entry['model']}_{entry['variant']}"
        items = entry['entries']
        coverage[key] = {
            'unique_configs': len(items),
            'v3_named_configs': sum(1 for x in items if x.get('named')),
            'stock_projection': sum(1 for x in items if x.get('kind') == 'stock-projection'),
            'tuned_only': sum(1 for x in items if x.get('kind') == 'tuned-only'),
            'mixed': sum(1 for x in items if x.get('kind') == 'mixed'),
        }

    v2_overlap = sorted(set(v2_field_to_grp) & v3_addrs)
    dav4_overlap = sorted(set(dav4_field_to_grp) & v3_addrs)
    require(len(v2_overlap) == 4 and len(dav4_overlap) == 6, 'overlap counts drifted')

    return {
        'schema': 'stage9-v3-gap-1',
        'rc5_settings_c_sha256': PINS['settings.c'],
        'stage7_index_sha256': INDEX_PIN,
        'physical_confirmation': False,
        'v3_physical_parity': False,
        'summary': {
            'v3_total_fields': 9,
            'v2_total_experimental_fields': 7,
            'v2_v3_address_overlap': v2_overlap,
            'v2_v3_overlap_count': len(v2_overlap),
            'v2_default_anchored_count': len(v2_default_anchored),
            'v2_conditional_only_count': len(v2_conditional_only),
            'v2_non_v3_extra_fields': v2_extra,
            'dav4_total_experimental_fields': 9,
            'dav4_v3_address_overlap': dav4_overlap,
            'dav4_v3_overlap_count': len(dav4_overlap),
            'dav4_default_anchored_count': 9,
            'dav4_non_v3_extra_fields': dav4_extra,
        },
        'v3_field_rows': rows,
        'stage7_dedup_coverage': coverage,
        'blocking_real_hardware_gaps': [
            'No verified USB/HID 0B:86 firmware command dispatcher in stock V2/DAV4 firmware',
            'No confirmed real-sensor page readback safety or aliasing proof on physical hardware',
            'No confirmed real sleep/wake RAM retention or hardware power-gating sequence',
            'No device-side non-volatile persistence (stage6/stage8 snapshots are PC-side only)',
            'No updater packaging, signature compatibility, or physical brick-recovery path',
        ],
    }


def main():
    matrix = build_matrix()
    out_path = HERE / 'v3_gap_matrix.json'
    out_path.write_text(json.dumps(matrix, indent=2, ensure_ascii=False) + '\n', encoding='utf8')
    print(json.dumps(matrix['summary'], indent=2, ensure_ascii=False))
    print(f'WROTE {out_path}')


if __name__ == '__main__':
    main()
