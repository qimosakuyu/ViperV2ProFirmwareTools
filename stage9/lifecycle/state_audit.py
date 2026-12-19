"""Stage 9 explicit 4-state offline recovery & cache-skip guard.
Separates:
  1. PowerState       (COLD_RESET / RETENTION_WAKE / UNKNOWN)
  2. HardwareState    (UNVERIFIED / ANCHOR_VERIFIED / DRIFTED / QUARANTINED)
  3. ModeCacheState   (INVALID / MATCHED / SUSPECT)
  4. HostOverrideState(EMPTY / ACTIVE / STALE)

Hard invariant:
  Whenever power_state is UNKNOWN or COLD_RESET, hardware_state != ANCHOR_VERIFIED,
  mode_cache_state != MATCHED, or host_override_state == STALE, refuse RAM cache-hit
  skipping and force a full factory mode-table reload + guarded overlay replay.
  Any anchor/bus failure quarantines the simulated board immediately with zero blind retry.
No real hardware, USB/HID, or stock firmware files are touched.
"""
from enum import Enum
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [
    str(ROOT / 'stage9' / 'codec'),
    str(ROOT / 'stage7'),
    str(ROOT / 'stage5'),
    str(ROOT / 'stage3'),
]

from integrated import Bench, reference, require


class PowerState(str, Enum):
    COLD_RESET = 'COLD_RESET'
    RETENTION_WAKE = 'RETENTION_WAKE'
    UNKNOWN = 'UNKNOWN'


class HardwareState(str, Enum):
    UNVERIFIED = 'UNVERIFIED'
    ANCHOR_VERIFIED = 'ANCHOR_VERIFIED'
    DRIFTED = 'DRIFTED'
    QUARANTINED = 'QUARANTINED'


class ModeCacheState(str, Enum):
    INVALID = 'INVALID'
    MATCHED = 'MATCHED'
    SUSPECT = 'SUSPECT'


class HostOverrideState(str, Enum):
    EMPTY = 'EMPTY'
    ACTIVE = 'ACTIVE'
    STALE = 'STALE'


class FourStateController:
    """Wraps stage7.integrated.Bench with explicit 4-state tracking and strict cache-skip refusal."""

    def __init__(self, model, variant, driver, *, conditional=False):
        self.model = model
        self.variant = variant
        self.conditional = conditional
        self.bench = Bench(model, variant, driver, conditional=conditional)

        self.power_state = PowerState.COLD_RESET
        self.hardware_state = HardwareState.UNVERIFIED
        self.mode_cache_state = ModeCacheState.INVALID
        self.host_override_state = HostOverrideState.EMPTY

        self.cache_skip_refused = 0
        self.forced_full_reloads = 0
        self.verified_cache_hits = 0
        self.history = []

    def snapshot(self):
        return {
            'power': self.power_state.value,
            'hardware': self.hardware_state.value,
            'mode_cache': self.mode_cache_state.value,
            'host_override': self.host_override_state.value,
            'mode': self.bench.mode,
            'dead': self.bench.dead,
            'selected': len(self.bench.selected),
            'cache_skip_refused': self.cache_skip_refused,
            'forced_full_reloads': self.forced_full_reloads,
            'verified_cache_hits': self.verified_cache_hits,
        }

    def can_skip_mode_table(self, target_mode):
        if self.bench.dead or self.hardware_state == HardwareState.QUARANTINED:
            return False
        if self.bench.mode != target_mode:
            return False
        return (
            self.power_state == PowerState.RETENTION_WAKE
            and self.hardware_state == HardwareState.ANCHOR_VERIFIED
            and self.mode_cache_state == ModeCacheState.MATCHED
            and self.host_override_state != HostOverrideState.STALE
        )

    def _quarantine(self, reason):
        self.hardware_state = HardwareState.QUARANTINED
        self.mode_cache_state = ModeCacheState.SUSPECT
        self.bench.retire()
        self.history.append(('quarantine', reason, self.snapshot()))

    def boot_to_mode(self, mode):
        require(self.hardware_state != HardwareState.QUARANTINED, 'board quarantined')
        self.power_state = PowerState.COLD_RESET
        self.hardware_state = HardwareState.UNVERIFIED
        self.mode_cache_state = ModeCacheState.INVALID
        try:
            self.bench.switch(mode)
        except Exception as exc:
            self._quarantine(f'boot:{exc}')
            raise
        self.power_state = PowerState.RETENTION_WAKE
        self.hardware_state = HardwareState.ANCHOR_VERIFIED
        self.mode_cache_state = ModeCacheState.MATCHED
        self.forced_full_reloads += 1
        self.history.append(('boot', mode, self.snapshot()))

    def apply_profile(self, profile, *, only_0742=False):
        require(self.hardware_state == HardwareState.ANCHOR_VERIFIED, 'hardware unverified')
        try:
            self.bench.apply(profile, only_0742=only_0742)
        except Exception as exc:
            self._quarantine(f'apply:{exc}')
            raise
        self.host_override_state = HostOverrideState.ACTIVE
        self.history.append(('apply', len(self.bench.selected), self.snapshot()))

    def inject_event(self, *, power=None, hardware=None, mode_cache=None, host_override=None):
        """Explicitly transition one or more of the 4 states (e.g. sleep/wake/unknown power)."""
        if power is not None:
            self.power_state = PowerState(power)
        if hardware is not None:
            self.hardware_state = HardwareState(hardware)
        if mode_cache is not None:
            self.mode_cache_state = ModeCacheState(mode_cache)
        if host_override is not None:
            self.host_override_state = HostOverrideState(host_override)
        self.history.append(('event', 'inject', self.snapshot()))

    def verify_anchors_now(self):
        """Perform read-only anchor + selected-field verification without writing."""
        require(not self.bench.dead and self.hardware_state != HardwareState.QUARANTINED, 'board quarantined')
        try:
            self.bench.verify()
        except Exception as exc:
            self._quarantine(f'verify:{exc}')
            raise
        self.hardware_state = HardwareState.ANCHOR_VERIFIED
        self.history.append(('verify', 'ok', self.snapshot()))

    def switch_or_recover(self, target_mode, *, request_cached=False):
        """Switch or recover to target_mode.
        If request_cached=True while any of the 4 states forbids skipping,
        explicitly refuse cache skip and force a full mode-table reload.
        """
        require(not self.bench.dead and self.hardware_state != HardwareState.QUARANTINED, 'board quarantined')
        allow_skip = self.can_skip_mode_table(target_mode)
        use_cached = False
        if request_cached:
            if allow_skip:
                use_cached = True
            else:
                self.cache_skip_refused += 1
                use_cached = False

        try:
            self.bench.once(self.bench._route, target_mode, None, False, use_cached)
        except Exception as exc:
            self._quarantine(f'route:{exc}')
            raise

        if use_cached:
            self.verified_cache_hits += 1
        else:
            self.forced_full_reloads += 1

        self.power_state = PowerState.RETENTION_WAKE
        self.hardware_state = HardwareState.ANCHOR_VERIFIED
        self.mode_cache_state = ModeCacheState.MATCHED
        if self.bench.selected:
            self.host_override_state = HostOverrideState.ACTIVE
        self.history.append(('switch_or_recover', (target_mode, request_cached, use_cached), self.snapshot()))
        return use_cached

    def retention_wake_replay(self):
        """Run guarded retention wake replay; only allowed when power state is known retention."""
        require(not self.bench.dead and self.hardware_state != HardwareState.QUARANTINED, 'board quarantined')
        require(self.power_state == PowerState.RETENTION_WAKE, 'cannot run retention wake in non-retention power state')
        try:
            self.bench.wake()
        except Exception as exc:
            self._quarantine(f'wake:{exc}')
            raise
        self.hardware_state = HardwareState.ANCHOR_VERIFIED
        self.mode_cache_state = ModeCacheState.MATCHED
        self.host_override_state = HostOverrideState.ACTIVE
        self.history.append(('retention_wake', 'ok', self.snapshot()))
