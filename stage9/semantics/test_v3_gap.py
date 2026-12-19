"""Verify Stage 9 V3 9-field parity gap matrix invariants and determinism."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from v3_gap_matrix import build_matrix
from tables import require


def main():
    m1 = build_matrix()
    m2 = build_matrix()
    require(m1 == m2, 'matrix non-deterministic')
    require(m1['physical_confirmation'] is False, 'must not claim physical confirmation')
    require(m1['v3_physical_parity'] is False, 'must not claim V3 physical parity')
    s = m1['summary']
    require(s['v3_total_fields'] == 9, 'v3 field count')
    require(s['v2_v3_overlap_count'] == 4, 'v2 overlap count')
    require(s['v2_default_anchored_count'] == 2, 'v2 default anchored')
    require(s['v2_conditional_only_count'] == 5, 'v2 conditional only')
    require(s['dav4_v3_overlap_count'] == 6, 'dav4 overlap count')
    require(s['dav4_default_anchored_count'] == 9, 'dav4 default anchored')

    # Check V2 05:44 explicitly marked blocked_by_factory_tail
    row_0544 = next(r for r in m1['v3_field_rows'] if r['addr'] == '05:44')
    require(row_0544['v2_status'] == 'blocked_by_factory_tail', '05:44 V2 status wrong')
    require(row_0544['dav4_status'] == 'default_anchored', '05:44 DAV4 status wrong')

    # Verify disk JSON matches fresh build
    disk_path = HERE / 'v3_gap_matrix.json'
    require(disk_path.exists(), 'v3_gap_matrix.json missing')
    require(json.loads(disk_path.read_text(encoding='utf8')) == m1, 'v3_gap_matrix.json stale')
    print('PASS V3 Gap Matrix: 9 V3 fields checked (V2 overlap 4/9 + 2/7 default anchor; DAV4 overlap 6/9 + 9/9 default anchor; physical=False)')


if __name__ == '__main__':
    main()
