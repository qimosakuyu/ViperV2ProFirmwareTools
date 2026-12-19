"""Paired ARM sensor-helper experiments. No USB, HID, updater or simulated proof()."""
from pathlib import Path
import gc
import hashlib
import json
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'stage3'))
from assemble import inputs
from channel import PIN, SITES
from dav4bus.probe import Probe
from fullv2 import V2
from lab import ENGINES
from native import DMA
from tables import digest, require
from unicorn import UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE
from v2bus.probe import FLAG, SPI


class Peripheral:
    """Inject faults only at the modelled peripheral boundary, not in ARM code."""
    fault_mode = 'none'
    selects = restores = 0

    def event(self, reg, value=None):
        if value is not None and reg == 127:
            if value:
                self.selects += 1
            else:
                self.restores += 1
            drop = (self.fault_mode == 'alias' and value != 0 or
                    self.fault_mode == 'transient' and value != 0 and self.selects == 2 or
                    self.fault_mode == 'restore' and value == 0 and self.restores == 4)
            if drop:
                return
        if self.fault_mode == 'disconnected' and self.selects >= 2:
            # Controller completes transfers; sensor no longer accepts them.
            return 255 if value is None else None
        return super().event(reg, value)

    def hook(self, u, addr, size, ctx):
        require(addr not in (self.proof, self.bus), 'unexpected simulated link/proof')
        return super().hook(u, addr, size, ctx)


class V2Device(Peripheral, V2):
    def mmio(self, u, kind, addr, size, value, ctx):
        super().mmio(u, kind, addr, size, value, ctx)
        if addr == SPI + 0x10 and value == 1:
            tx,n = struct.unpack('<II', u.mem_read(SPI+0x544,8))
            rx,m = struct.unpack('<II', u.mem_read(SPI+0x534,8))
            self.frames.append((u.mem_read(tx,n).hex(),u.mem_read(rx,m).hex()))


class DAV4Device(Peripheral, Probe):
    def poll(self, u, kind, addr, size, value, ctx):
        pending = self.pending
        super().poll(u, kind, addr, size, value, ctx)
        if pending and not self.pending:
            rx,n,m,pkt,_ = pending
            self.frames.append((pkt.hex(),u.mem_read(rx,m).hex()))


def make(model, image):
    parts = [{'address': hex(addr)} for addr in SITES[model][:2]]
    return V2Device(image, parts) if model == 'v2' else DAV4Device(image, parts)


class Watch:
    """Compare controller-side execution only; never feed page/data into decisions."""
    def __init__(self, board, detailed=False):
        self.b = board
        board.frames = []
        self.records = []
        self.stream = hashlib.sha256() if detailed else None
        if detailed:
            # Basic blocks and emulated CPU writes, not our Python model state.
            board.u.hook_add(UC_HOOK_BLOCK, self.pc)
            board.u.hook_add(UC_HOOK_MEM_WRITE, self.mem)

    def pc(self, u, addr, size, ctx):
        self.stream.update(struct.pack('<BII', 0, addr, size))

    def mem(self, u, kind, addr, size, value, ctx):
        self.stream.update(struct.pack('<BIB', kind, addr, size))
        self.stream.update((value % (1 << (8 * size))).to_bytes(size, 'little'))

    def completed(self):
        return self.b.irq_count if self.b.v2 else len(self.b.polls)

    def op(self, reg, value=None):
        b = self.b
        previous = self.completed()
        result = b.call(reg, 0 if value is None else value, direct=b.rd if value is None else b.wr)
        # Include more information than an ordinary host report: helper R0,
        # ready/busy byte, end bit and number of completions for this call.
        self.records.append((reg, value, result, b.peek(b.flag),
                             b.peek(FLAG if b.v2 else DMA+0x108), self.completed()-previous))
        require(len(b.frames) == self.completed(), 'controller frames not matched')
        return result

    def finish(self):
        require(self.stream is not None and self.stream.digest() != hashlib.sha256().digest(),
                'instrumentation missing')
        expected = []
        for reg,value,result,_,_,_ in self.records:
            if value is not None:
                expected.append((bytes([reg | 128,value]).hex(),''))
            elif self.b.v2:
                expected.extend([(f'{reg:02x}',''),('',f'{result:02x}')])
            else:
                expected.append((f'{reg:02x}00ff',f'0000{result:02x}'))
        require(self.b.frames == expected, 'frame or result mismatch')
        return dict(operations=self.records, controller_tx_rx=self.b.frames,
                    cpu_trace_sha256=self.stream.hexdigest())


def transaction(new, key, fault, target=0x55, same_guard=True):
    page, reg = key
    b = new()
    b.data = {key: 0x31, (0, reg): 0x31, (0, 64): 166, (page, 64): 166 if same_guard else 99}
    b.fault_mode = fault
    w = Watch(b, detailed=True)
    original = []
    # Pre-read, write plus immediate read, then two independent page cycles.
    for step in range(4):
        w.op(127, page)
        if step == 1:
            w.op(reg, target)
        original.append(w.op(reg))
        w.op(127, 0)
    if target != 255:
        # Synthetic guard: no claim 00:40 or a nonzero-page alias is safe to probe.
        w.op(64)
    require(all(row[-1] == (2 if row[1] is None and b.v2 else 1)
                for row in w.records), 'controller completion missing')
    truth = dict(target=b.data[key], default_alias=b.data[0, reg], final_page=b.page)
    return w.finish(), original, truth


def comparisons(new, key):
    page, reg = key

    def run(fault, target=0x55, same_guard=True):
        return transaction(new, key, fault, target, same_guard)

    normal, successful, good = run('none')
    wrong, repeated, bad = run('alias')
    require(normal == wrong and successful == repeated == [49, 85, 85, 85], 'persistent alias')
    require(good == dict(target=85, default_alias=49, final_page=0) and
            bad == dict(target=49, default_alias=85, final_page=0), 'alias ground truth')
    once, sampled, actual = run('transient')
    require(once != normal and sampled == [49, 85, 49, 49] and actual == bad, 'single miss')
    restore, reads, unrestored = run('restore')
    require(restore == normal and reads == successful and unrestored['final_page'] == page,
            'hidden restore failure')
    different, _, wrong_guard = run('restore', same_guard=False)
    require(different != normal and different['operations'][-1][2] == 99 and
            wrong_guard == unrestored, 'distinct guard')
    ff, real, present = run('none', 255)
    unplugged, stuck, absent = run('disconnected', 255)
    require(ff == unplugged and real == stuck == [49, 255, 255, 255] and
            present['target'] == 255 and absent['target'] == 49, 'read-high collision')
    return dict(field=f'{page:02X}:{reg:02X}', normal_alias_restore_common=normal,
                normal=good, persistent_miss=bad, lost_restore=unrestored,
                transient_reads=sampled, persistent_reads=repeated,
                valid_ff_and_disconnected_common=ff, valid_ff=present, disconnected=absent)


def sentinel(new, key):
    page, reg = key
    out = {}
    for case in ('legal', 'blocked', 'timeout'):
        b = new()
        if case == 'timeout' and b.v2:
            continue  # No built-in V2 timeout in this loop.
        w = Watch(b)
        value = 0 if b.v2 else 255
        b.data[key] = value if case == 'legal' else 71
        w.op(127, page)  # The previous transfer has completed.
        if case == 'blocked':
            b.byte(b.flag, int(b.v2))
        elif case == 'timeout':
            b.delay = 102
        require(w.op(reg) == value, 'read sentinel changed')
        _, _, result, gate, end, count = w.records[-1]
        require(count == ((2 if b.v2 else 1) if case == 'legal' else 0), 'completion mismatch')
        require(bool(b.pending) == (case == 'timeout'), 'pending transfer mismatch')
        out[case] = dict(result=result, gate=gate, end=end, completions=count,
                         pending=bool(b.pending), stored=b.data[key])
    require(out['legal']['end'] == out['blocked']['end'], 'end bit unexpectedly discriminates')
    if 'timeout' in out:
        require(out['legal']['end'] == out['timeout']['end'] and
                out['legal']['gate'] == out['timeout']['gate'], 'timeout snapshots differ')
    return out


def run(model, image):
    def new():
        return make(model, image)
    keys = new().keys
    require(len(set(keys)) == (7 if model == 'v2' else 9), 'incorrect field count')
    example = None
    for i, key in enumerate(keys):
        pair = comparisons(new, key)
        if i == 0:
            example = pair
        errors = sentinel(new, key)
        if i == 0:
            representative = errors
        require(errors == representative, 'sentinel behaviour differs by field')
        gc.collect()
    return dict(fields=[f'{a:02X}:{r:02X}' for a,r in keys], example=example,
                sentinel=representative, matched_per_case=len(keys))


def main():
    output = dict(scope='offline ARM helpers; synthetic peripheral faults; no proof() or hardware',
                  operation_columns=['reg','write_or_null','r0','gate','end','completions'])
    for model,path in inputs():
        images = {'stock': ENGINES[model].load(path)}
        for v in ('result', 'tuned'):
            data = (ROOT/'stage3/images'/f'{model}-{v}.offline.bin').read_bytes()
            require(digest(data) == PIN[model,v], 'image drift')
            images[v] = data
        observations = {name: run(model, body) for name,body in images.items()}
        require(observations['stock'] == observations['result'] == observations['tuned'],
                'evidence changed between variants')
        output[model] = dict(images={k:digest(v) for k,v in images.items()},
                             **observations['stock'])
    print(json.dumps(output, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
