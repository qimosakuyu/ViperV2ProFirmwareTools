"""Stage 9 4-state offline audit & recovery regression suite.
Runs on real RC5 C codec DLL + real guarded 450B ARM engine in Unicorn.
No real hardware, USB/HID, or stock file mutation.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [
    str(HERE),
    str(ROOT / 'stage9' / 'codec'),
    str(ROOT / 'stage7'),
    str(ROOT / 'stage5'),
    str(ROOT / 'stage3'),
]

from rc5 import native_rc5_driver
from state_audit import (
    FourStateController,
    HardwareState,
    HostOverrideState,
    ModeCacheState,
    PowerState,
)
from console import profile
from tables import require
from test_channel import rejects


def test_cache_skip_refusal_matrix(driver):
    """Verify all 4 unsafe state conditions strictly refuse cache-skip and force full reload."""
    cases = [
        ('unknown_power', dict(power=PowerState.UNKNOWN)),
        ('cold_reset', dict(power=PowerState.COLD_RESET)),
        ('hw_unverified', dict(hardware=HardwareState.UNVERIFIED)),
        ('hw_drifted', dict(hardware=HardwareState.DRIFTED)),
        ('cache_suspect', dict(mode_cache=ModeCacheState.SUSPECT)),
        ('cache_invalid', dict(mode_cache=ModeCacheState.INVALID)),
        ('host_stale', dict(host_override=HostOverrideState.STALE)),
    ]
    checked = 0
    for model, variant, donors, cond, only_0742, mode_a in [
        ('v2', 'result', {'surface': 2}, False, False, 1),
        ('v2', 'result', {'timing': 2}, False, True, 2),
        ('v2', 'tuned', {'timing': 2, 'surface': 1}, True, False, 3),
        ('dav4', 'result', {'timing': 12, 'surface': 3, 'mode44': 2}, False, False, 8),
        ('dav4', 'tuned', {'timing': 1, 'surface': 4, 'mode44': 3}, False, False, 13),
    ]:
        p = profile(model, variant, donors)
        for label, inject_kw in cases:
            ctl = FourStateController(model, variant, driver, conditional=cond)
            ctl.boot_to_mode(mode_a)
            ctl.apply_profile(p, only_0742=only_0742)
            # Corrupt active simulated sensor values (simulating loss across sleep/unknown power)
            for k, v in ctl.bench.selected.items():
                ctl.bench.b.data[k] = v ^ 0xFF
            ctl.inject_event(**inject_kw)
            require(ctl.can_skip_mode_table(mode_a) is False, f'{model}/{label} allowed unsafe skip')
            used_cache = ctl.switch_or_recover(mode_a, request_cached=True)
            require(used_cache is False, f'{model}/{label} skipped mode table!')
            require(ctl.cache_skip_refused == 1, f'{model}/{label} refusal count mismatch')
            require(ctl.forced_full_reloads == 2, f'{model}/{label} forced reload count mismatch')
            # Confirm hardware values recovered to expected overlay
            for k, v in ctl.bench.selected.items():
                require(ctl.bench.b.data[k] == v, f'{model}/{label} failed to restore {k}')
            checked += 1

        # Positive control: when ALL 4 states are verified & intact, cached hit is permitted
        ctl = FourStateController(model, variant, driver, conditional=cond)
        ctl.boot_to_mode(mode_a)
        ctl.apply_profile(p, only_0742=only_0742)
        for k, v in ctl.bench.selected.items():
            ctl.bench.b.data[k] = v ^ 0xFF
        require(ctl.can_skip_mode_table(mode_a) is True, f'{model} clean retention should allow skip')
        used_cache = ctl.switch_or_recover(mode_a, request_cached=True)
        require(used_cache is True and ctl.verified_cache_hits == 1 and ctl.cache_skip_refused == 0,
                f'{model} clean cached hit failed')
        for k, v in ctl.bench.selected.items():
            require(ctl.bench.b.data[k] == v, f'{model} cached replay missed {k}')
        checked += 1

    return checked


def test_v2_default_init_and_wake_quarantine(driver):
    """V2 default init must keep 06-page fields withheld even after wake/recovery;
    corrupted 00:7A or 07:51 anchor must quarantine with zero blind retry.
    """
    # 1. Default V2 (conditional=False) cannot smuggle timing group (needs 06-page anchor)
    ctl = FourStateController('v2', 'result', driver, conditional=False)
    ctl.boot_to_mode(0)
    timing_prof = profile('v2', 'result', {'timing': 2})
    rejects(lambda: ctl.apply_profile(timing_prof, only_0742=False), 'missing independent page evidence')
    require(ctl.hardware_state == HardwareState.QUARANTINED and ctl.bench.dead, 'failed apply not quarantined')
    # Further operations must be rejected immediately with zero writes
    tries_before = ctl.bench.tries
    rejects(lambda: ctl.switch_or_recover(1), 'board quarantined')
    require(ctl.bench.tries == tries_before, 'quarantined board issued extra write')

    # 2. V2 conditional=True: retention wake succeeds cleanly when 00:7A anchor is intact
    ctl2 = FourStateController('v2', 'result', driver, conditional=True)
    ctl2.boot_to_mode(0)
    full_prof = profile('v2', 'result', {'timing': 2, 'surface': 1})
    ctl2.apply_profile(full_prof)
    ctl2.retention_wake_replay()
    require(ctl2.hardware_state == HardwareState.ANCHOR_VERIFIED, 'clean wake failed')

    # 3. V2 conditional=True: if sleep loses 00:7A (collides with 06:7A), wake MUST abort & quarantine
    ctl3 = FourStateController('v2', 'result', driver, conditional=True)
    ctl3.boot_to_mode(0)
    ctl3.apply_profile(full_prof)
    ctl3.bench.b.data[(0, 0x7A)] = ctl3.bench.b.data[(6, 0x7A)]  # simulate lost 00:7A colliding with page 6
    rejects(lambda: ctl3.retention_wake_replay(), 'driver rejected')
    require(ctl3.hardware_state == HardwareState.QUARANTINED and ctl3.bench.dead, 'lost 00:7A not quarantined')

    # 4. V2 default: unknown power cannot call retention_wake_replay directly
    ctl4 = FourStateController('v2', 'result', driver, conditional=False)
    ctl4.boot_to_mode(0)
    ctl4.apply_profile(profile('v2', 'result', {'surface': 2}))
    ctl4.inject_event(power=PowerState.UNKNOWN)
    rejects(lambda: ctl4.retention_wake_replay(), 'non-retention power state')


def test_dav4_cross_mode_and_anchor_drift(driver):
    """DAV4 M13 -> M8 -> unknown power -> M8 forced reload preserves 00:40 history;
    corrupted page anchor during sleep quarantines cleanly.
    """
    p = profile('dav4', 'result', {'timing': 12, 'surface': 3, 'mode44': 2})
    ctl = FourStateController('dav4', 'result', driver)
    ctl.boot_to_mode(13)
    ctl.apply_profile(p)
    ctl.switch_or_recover(8, request_cached=False)
    # Simulate unknown power event while RAM cache still says mode 8
    for k, v in ctl.bench.selected.items():
        ctl.bench.b.data[k] = v ^ 0xFF
    ctl.inject_event(power=PowerState.UNKNOWN, mode_cache=ModeCacheState.SUSPECT)
    used_cache = ctl.switch_or_recover(8, request_cached=True)
    require(used_cache is False and ctl.cache_skip_refused == 1, 'DAV4 M13->M8 unknown wake skipped cache')
    ctl.verify_anchors_now()
    # Now clean retention wake on M8
    ctl.retention_wake_replay()

    # Negative: corrupt page 0x0C anchor on DAV4 before retention wake -> must quarantine
    ctl2 = FourStateController('dav4', 'tuned', driver)
    ctl2.boot_to_mode(3)
    ctl2.apply_profile(profile('dav4', 'tuned', {'timing': 1, 'surface': 4, 'mode44': 3}))
    # Corrupt default page 00:40 so anchor check detects drift
    ctl2.bench.b.data[(0, 0x40)] ^= 0xFF
    rejects(lambda: ctl2.retention_wake_replay(), 'driver rejected')
    require(ctl2.hardware_state == HardwareState.QUARANTINED and ctl2.bench.dead, 'DAV4 drift not quarantined')


def main():
    with native_rc5_driver() as drv:
        n_matrix = test_cache_skip_refusal_matrix(drv)
        print(f'PASS 4-State Matrix: {n_matrix} scenarios (35 unsafe cache-skip refusals + 5 verified cached hits) on RC5 DLL + 450B ARM')
        test_v2_default_init_and_wake_quarantine(drv)
        print('PASS V2 Lifecycle: default-init 06-page withheld, clean conditional wake, lost 00:7A quarantine, unknown-power wake guard')
        test_dav4_cross_mode_and_anchor_drift(drv)
        print('PASS DAV4 Lifecycle: M13->M8 unknown-power forced reload, clean retention wake, 00:40 drift quarantine')
    print('PASS ALL: stage9 4-state offline audit 100% green (simulator only, no real hardware)')


if __name__ == '__main__':
    main()
