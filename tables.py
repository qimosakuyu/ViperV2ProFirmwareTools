"""Pinned raw-image mode tables. No device access; calls stop at the bus helpers."""
from dataclasses import dataclass, replace
from hashlib import sha256
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

BASE = {"v2": 0x26000, "dav4": 0x0E06C000}
PIN = {"v2": "640ac07964f9698f64c81281608d8c90eddff3b38c48238bf7ece73ed67c8acf",
       "dav4": "bbd18ebd210dd7aeef8839c77d169c399e106441988d41aadb9f403a08b246bf"}
ENTRIES = {
    "v2": (0x2D710, 0x2D9CA, 0x2DC84, 0x2DF50),
    "dav4": (0xE083040, 0xE0834B0, 0xE080874, 0xE080CE0, 0xE08114C,
             0xE0815B8, 0xE081A24, 0xE081E90, 0xE0822FC, 0xE082768,
             0xE082BD4, 0xE083920, 0xE083D84, 0xE0841E8)}
GROUPS = {
    "timing": ("07:42", "06:53", "06:62", "06:6D", "06:6E", "06:6F"),
    "surface": ("0C:4D", "18:54"),
    "mode44": ("05:44",),
}

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def digest(data):
    return sha256(data).hexdigest()

def groups(model):
    if model == "v2":
        return {"timing": GROUPS["timing"], "surface": ("0C:4D",)}
    return GROUPS.copy()

@dataclass(frozen=True)
class Event:
    kind: str
    key: str
    value: int
    call: int
    source: int | None

def trace(model, data, mode, initial=0xA6):
    """Interpret actual straight-line Thumb code, including data islands and V2 tails.
    SPI is a call log with one modeled register read, not a peripheral simulation.
    """
    base = BASE[model]
    v2 = model == "v2"
    writer, reader = (0x393C4, 0x3935C) if v2 else (0xE0977F8, 0xE0977A8)
    pc = ENTRIES[model][mode]
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    ins = {}
    for a, n in [(pc, 0x2D0 if v2 else 0x470)] + (
            [(0x2E220, 14), (0x390E0, 30), (0x39176, 54)] if v2 else []):
        ins.update((i.address, i) for i in md.disasm(data[a-base:a-base+n], a))
    bank, log, regs, ret = 0, [], {}, None
    for _ in range(550):
        i = ins[pc]
        addr, pc = pc, pc+i.size
        op, args = i.mnemonic, i.op_str.split(", ")
        if op in ("push", "pop.w", "nop.w"):
            continue
        if op == "ldr" and args[0] == "r4":
            regs["r4"] = (-1, None)  # mutex address, not a sensor parameter
        elif op == "movs":
            regs[args[0]] = (int(args[1][1:], 0), addr)
        elif op == "mov":
            regs[args[0]] = (regs[args[1]][0], None)
        elif op in ("and", "orr"):
            val, mask = regs[args[1]][0], int(args[2][1:], 0)
            regs[args[0]] = (val & mask if op == "and" else val | mask, None)
        elif op in ("bl", "b", "b.w"):
            target = int(args[0][1:], 0)
            if target == writer:
                reg = regs["r0"][0]
                value, src = regs["r1"]
                require(0 <= reg <= 127 and 0 <= value <= 255, "invalid bus arguments")
                log.append(Event("write", f"{bank:02X}:{reg:02X}", value, addr, src))
                if reg == 127:
                    bank = value
                if op == "b.w":
                    if ret is None:
                        break
                    pc, ret = ret, None
            elif target == reader:
                require((bank, regs["r0"][0]) == (0, 0x40), "unmodeled read")
                log.append(Event("read", "00:40", initial, addr, None))
            elif v2 and target in (0x2E220, 0x390E0, 0x39176):
                if op == "bl":
                    ret = pc
                pc = target
                continue
            elif not v2 and op == "b" and target == pc+4:
                pc = target  # branch over a four-byte literal
                continue
            elif not v2 and target in (0xE094D84, 0xE080800, 0xE094E80):
                log.append(Event("helper", hex(target), 0, addr, None))
                if target == 0xE094E80:
                    break
            else:
                raise ValueError(f"unexpected branch at {addr:#x}")
            for r in ("r0", "r1", "r2", "r3"):
                regs.pop(r, None)
            if target == reader:
                regs["r0"] = (initial, None)
        else:
            raise ValueError(f"unmodeled {addr:#x} {op} {i.op_str}")
    else:
        raise ValueError("table did not return")
    n = (95 if mode < 2 else 96) if v2 else 136
    require(bank == 0 and sum(e.kind == "write" for e in log) == n, "bank/count")
    if v2:
        require([e.value for e in log if e.key == "05:44"] == [69 if mode < 2 else 5, 5],
                "V2 common tail changed")
    else:
        require([e.key for e in log if e.kind == "helper"] ==
                ["0xe094d84", "0xe080800", "0xe094e80"], "DAV4 helper order")
    return log

def decode(model, data, initial=0xA6):
    return [trace(model, data, m, initial) for m in range(len(ENTRIES[model]))]

def one(log, key):
    matches = [e for e in log if e.kind == "write" and e.key == key]
    require(len(matches) == 1 and matches[0].source is not None, f"ambiguous field {key}")
    return matches[0]

def inventory(model, logs):
    return [{group: " ".join(f"{one(log,k).value:02X}" for k in keys)
             for group, keys in groups(model).items()} for log in logs]

def plan(model, stock, rules, logs):
    """Each donor is from unmodified, same-model stock. No chaining or free-form offsets."""
    require(digest(stock) == PIN[model], "stock identity")
    require(type(rules) is list, "rules must be a list")
    expected = [row.copy() for row in logs]
    changes, used = {}, set()
    for rule in rules:
        require(type(rule) is dict and set(rule) == {"to","from","group"}, "invalid rule")
        group, donor, dest = rule["group"], rule["from"], rule["to"]
        require(type(group) is str and group in groups(model), "unknown group")
        valid = lambda x: type(x) is int and 0 <= x < len(logs)
        require(valid(donor) and (dest == "*" or valid(dest)), "invalid mode")
        for m in range(len(logs)) if dest == "*" else [dest]:
            require((m, group) not in used, "overlapping assignments")
            used.add((m, group))
            for key in groups(model)[group]:
                old, value = one(logs[m], key), one(logs[donor], key).value
                pos = old.source - BASE[model]
                require(stock[pos:pos+2] == bytes((old.value,0x21)), "not MOVS r1, #imm8")
                require(old.call == old.source+4 and stock[pos+2:pos+4] ==
                        bytes((int(key[-2:],16),0x20)), "not independent register argument")
                if value == old.value:
                    continue
                require(pos not in changes, "aliased source")
                changes[pos] = value
                expected[m][logs[m].index(old)] = replace(old, value=value)
    return changes, expected
