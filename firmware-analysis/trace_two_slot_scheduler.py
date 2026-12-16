#!/usr/bin/env python3
"""Trace the secondary two-slot scheduler and candidate NDTP state-3 callback."""
from pathlib import Path
import struct
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_OP_MEM, ARM_REG_PC

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "two-slot-scheduler-trace.md"
ih = IntelHex(str(HEX))
mem = {a: ih[a] for a in ih.addresses()}
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = True
addrs = sorted(a for a in mem if 0x08000000 <= a < 0x09000000)
runs = []
if addrs:
    start = prev = addrs[0]
    for a in addrs[1:]:
        if a != prev + 1:
            if prev - start >= 8:
                runs.append((start, prev + 1))
            start = a
        prev = a
    if prev - start >= 8:
        runs.append((start, prev + 1))
ins = []
for lo, hi in runs:
    ins.extend(md.disasm(bytes(mem[a] for a in range(lo, hi)), lo))
ins.sort(key=lambda x: x.address)

FUNCTIONS = {
    0x0802C876: "pending-state callback candidate",
    0x0802C7D4: "sentinel-30 consumer",
    0x08037AB4: "two-slot scheduler dispatcher",
    0x08037940: "two-slot scheduler initializer",
    0x08037A10: "scheduler record callback dispatcher",
    0x08037AB4: "two-slot callback dispatcher",
    0x0802D9B0: "callback-record A initializer",
    0x0802DA3A: "callback-record A dispatcher",
    0x080337DE: "callback-record B initializer/dispatcher",
    0x08033866: "callback-record B secondary dispatcher",
    0x0805424E: "main-loop scheduler caller",
    0x0804004E: "peripheral callback caller A",
    0x08040190: "peripheral callback caller B",
    0x0804A926: "callback-record A activation path",
    0x0803FDF2: "callback-record A peripheral dispatcher",
    0x08054236: "NDTP state-3 helper",
    0x0803EBF0: "MSG event routine",
    0x0803F04C: "MSG field writer",
}
PTRS = {0x0802C877, 0x0802C7D5, 0x0802C8CD, 0x08054237}
GLOBALS = {
    "secondary scheduler base": 0x200001FC,
    "slot0 record +0": 0x200001FC,
    "slot0 record +4": 0x20000200,
    "slot0 callback +0x14": 0x20000210,
    "slot0 gate +0x24": 0x20000220,
    "slot1 record +0": 0x20000224,
    "slot1 record +4": 0x20000228,
    "slot1 callback +0x14": 0x20000238,
    "slot1 gate +0x24": 0x20000248,
    "mode byte A": 0x2001409C,
    "mode byte B": 0x2001409D,
    "NDTP state +0x5BA": 0x20015472,
    "selector": 0x20014960,
    "selector source": 0x20002C51,
    "RTC pending flag": 0x2001E274,
    "persistent input word": 0x20003196,
    "callback record A base": 0x200002E4,
    "record A callback +0": 0x200002E4,
    "record A context +4": 0x200002E8,
    "record A callback +0x14": 0x200002F8,
    "record A callback/data +0x18": 0x200002FC,
    "record A gate +0x20": 0x20000304,
    "callback record B base": 0x20000308,
    "record B callback +0": 0x20000308,
    "record B callback +4": 0x2000030C,
    "record B callback +0x0C": 0x20000314,
    "record B callback +0x1C": 0x20000324,
    "record B data +0x20": 0x20000328,
    "record B data +0x24": 0x2000032C,
    "record B gate +0x28": 0x20000330,
}

def word(addr):
    if all(addr + i in mem for i in range(4)):
        return sum(mem[addr + i] << (8 * i) for i in range(4))
    return None

def decode_lz_block(src, output_length):
    p = src
    out = bytearray()
    steps = 0
    while len(out) < output_length:
        steps += 1
        if steps > 100000:
            raise RuntimeError("LZ block exceeded command limit")
        ctrl = mem[p]
        p += 1
        literal_count = ctrl & 7
        if literal_count == 0:
            literal_count = mem[p]
            p += 1
        run_count = ctrl >> 4
        if run_count == 0:
            run_count = mem[p]
            p += 1
        literal_count = (literal_count - 1) & 0xFFFFFFFF
        while literal_count:
            out.append(mem[p])
            p += 1
            literal_count -= 1
        if ctrl & 8:
            offset = mem[p]
            p += 1
            run_count += 2
            ref = len(out) - offset
            while run_count:
                run_count -= 1
                if ref < 0 or ref >= len(out):
                    raise RuntimeError(f"Invalid LZ back-reference at {p:#x}")
                out.append(out[ref])
                ref += 1
        else:
            while run_count:
                run_count -= 1
                out.append(0)
        if len(out) > output_length:
            raise RuntimeError("LZ block overran declared output length")
    return bytes(out), p - src, steps

def write_reg(x, regs):
    ops = x.operands
    if not ops or ops[0].type != ARM_OP_REG:
        return
    dst = ops[0].reg
    m = x.mnemonic.lower()
    if len(ops) >= 2 and ops[1].type == ARM_OP_IMM:
        val = ops[1].imm & 0xFFFFFFFF
        if m == "movw":
            regs[dst] = val & 0xFFFF
            return
        if m == "movt" and dst in regs:
            regs[dst] = ((val & 0xFFFF) << 16) | (regs[dst] & 0xFFFF)
            return
        if m in ("mov", "movs", "adr"):
            regs[dst] = val
            return
    if len(ops) >= 2 and ops[1].type == ARM_OP_REG:
        src = ops[1].reg
        if m in ("mov", "movs") and src in regs:
            regs[dst] = regs[src]
            return
        if m.startswith(("add", "sub")) and src in regs and len(ops) >= 3:
            rhs = None
            if ops[2].type == ARM_OP_IMM:
                rhs = ops[2].imm
            elif ops[2].type == ARM_OP_REG and ops[2].reg in regs:
                rhs = regs[ops[2].reg]
                if ops[2].shift.type:
                    rhs = (rhs << ops[2].shift.value) & 0xFFFFFFFF
            if rhs is not None:
                regs[dst] = (regs[src] + (rhs if m.startswith("add") else -rhs)) & 0xFFFFFFFF
                return
    if len(ops) >= 2 and ops[1].type == ARM_OP_MEM and m.startswith("ldr") and ops[1].mem.base == ARM_REG_PC:
        literal = ((x.address + 4) & ~3) + ops[1].mem.disp
        val = word(literal)
        if val is not None:
            regs[dst] = val
            return
    regs.pop(dst, None)

# Decode the actual startup RAM image. The loader descriptor at 0x08062760
# points to the compressed 0x20000000 image; 0x0800EED4 is a different image.
descriptor = [word(0x08062760 + 4 * i) for i in range(8)]
ram_image, compressed_size, lz_steps = decode_lz_block(descriptor[0], descriptor[2])
if descriptor[1] != 0x20000000 or len(ram_image) != descriptor[2]:
    raise RuntimeError("Unexpected main RAM image descriptor")

lines = [
    "# Secondary two-slot scheduler and NDTP state-3 callback trace", "",
    f"- Firmware: {HEX.name}",
    f"- Decoded Thumb instructions: {len(ins):,}; Flash ranges: {len(runs)}.",
    f"- Main startup RAM image: source 0x{descriptor[0]:08X}, destination 0x{descriptor[1]:08X}, size 0x{descriptor[2]:X}; compressed bytes 0x{compressed_size:X}; LZ commands {lz_steps}.",
    "- Constant-proven references only; dynamic aliases and runtime ordering are not inferred.",
    "- No firmware bytes are modified.", "",
    "## Initial callback pointers from the decompressed startup RAM image", ""
]
initial_fields = [
    ("slot0 +0", 0x200001FC), ("slot0 +4", 0x20000200), ("slot0 +8", 0x20000204),
    ("slot0 +0x0C", 0x20000208), ("slot0 +0x10", 0x2000020C), ("slot0 +0x14 callback", 0x20000210),
    ("slot0 +0x24 gate", 0x20000220),
    ("slot1 +0", 0x20000224), ("slot1 +4", 0x20000228), ("slot1 +8", 0x2000022C),
    ("slot1 +0x0C", 0x20000230), ("slot1 +0x10", 0x20000234), ("slot1 +0x14 callback", 0x20000238),
    ("slot1 +0x24 gate", 0x20000248),
    ("record A +0", 0x200002E4), ("record A +4", 0x200002E8),
    ("record A +0x10", 0x200002F4), ("record A +0x14 callback", 0x200002F8),
    ("record A +0x18", 0x200002FC), ("record A +0x20 gate", 0x20000304),
    ("record B +0", 0x20000308), ("record B +4", 0x2000030C),
    ("record B +0x0C", 0x20000314), ("record B +0x10", 0x20000318),
    ("record B +0x14", 0x2000031C), ("record B +0x18", 0x20000320),
    ("record B +0x1C callback", 0x20000324), ("record B +0x28 gate", 0x20000330),
]
for label, addr in initial_fields:
    off = addr - descriptor[1]
    value = struct.unpack_from("<I", ram_image, off)[0]
    lines.append(f"- {label} @ 0x{addr:08X}: 0x{value:08X}" + (" (Thumb)" if value & 1 else ""))
lines.append("- Candidate Thumb pointer 0x0802C877 is not present in these initialized callback fields.")
lines += ["", "## Direct branch/call references to scheduler and candidate functions", ""]
refs = []
for x in ins:
    if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)):
        continue
    for op in x.operands:
        if op.type == ARM_OP_IMM and (op.imm & ~1) in FUNCTIONS:
            dest = op.imm & ~1
            refs.append((x.address, dest, x.mnemonic, x.op_str))
for a, dest, m, op in refs:
    lines.append(f"- 0x{a:08X} -> 0x{dest:08X} ({FUNCTIONS[dest]}): {m} {op}")
if not refs:
    lines.append("- none")

lines += ["", "## Raw Thumb pointer scan (all byte offsets in initialized Flash)", ""]
for ptr in sorted(PTRS):
    hits = [a for a in addrs if word(a) == ptr]
    lines.append(f"- 0x{ptr:08X}: " + (", ".join(f"0x{x:08X}" for x in hits) if hits else "no raw occurrence"))

lines += ["", "## Constant-proven RAM reads/writes", ""]
events = {name: [] for name in GLOBALS}
regs = {}
prev = None
for x in ins:
    if not x.id:
        regs.clear()
        prev = None
        continue
    if prev is not None and x.address != prev:
        regs.clear()
    prev = x.address + x.size
    m = x.mnemonic.lower()
    for op in x.operands:
        if op.type != ARM_OP_MEM or op.mem.base not in regs:
            continue
        base = regs[op.mem.base]
        idx = regs.get(op.mem.index, 0) if op.mem.index else 0
        if op.mem.index and op.mem.index not in regs:
            continue
        ea = (base + op.mem.disp + idx * (op.mem.scale or 1)) & 0xFFFFFFFF
        for name, target in GLOBALS.items():
            if ea == target:
                kind = "WRITE" if m.startswith(("str", "stm")) else "READ" if m.startswith("ldr") else "ACCESS"
                events[name].append((x.address, kind, x.mnemonic, x.op_str))
    write_reg(x, regs)
for name, target in GLOBALS.items():
    lines.append(f"### {name} — 0x{target:08X}")
    rows = events[name]
    if rows:
        for a, kind, m, op in rows:
            lines.append(f"- 0x{a:08X} {kind}: {m} {op}")
    else:
        lines.append("- no constant-proven access found")
    lines.append("")

lines += ["## PC-relative references into candidate Flash data range 0x08062800..0x08062B00", ""]
data_refs = []
for x in ins:
    if not x.id:
        continue
    for op in x.operands:
        if op.type == ARM_OP_MEM and op.mem.base == ARM_REG_PC:
            target = ((x.address + 4) & ~3) + op.mem.disp
            if 0x08062800 <= target < 0x08062B00:
                data_refs.append((x.address, target, x.mnemonic, x.op_str))
        elif op.type == ARM_OP_IMM and x.mnemonic.lower() == "adr":
            target = op.imm
            if 0x08062800 <= target < 0x08062B00:
                data_refs.append((x.address, target, x.mnemonic, x.op_str))
for a, target, m, op in data_refs:
    lines.append(f"- 0x{a:08X} -> 0x{target:08X}: {m} {op}")
if not data_refs:
    lines.append("- no PC-relative literal/ADR reference found")

lines += ["", "## Focused disassembly windows", ""]
windows = [
    (0x0802C876, 0x0802C8D0, "candidate pending-state callback"),
    (0x0802D5B4, 0x0802D61C, "mode-byte derivation from persistent input"),
    (0x08037940, 0x08037AB4, "secondary scheduler initialization"),
    (0x08037AB4, 0x08037B40, "secondary scheduler callback dispatch"),
    (0x0802D9B0, 0x0802DA62, "callback-record A initialization and dispatch"),
    (0x080337DE, 0x0803387C, "callback-record B initialization and dispatch"),
    (0x0805424E, 0x08054268, "main-loop callback dispatch sequence"),
    (0x0804004E, 0x080400A0, "peripheral callback caller A"),
    (0x08040190, 0x080401E0, "peripheral callback caller B"),
    (0x0803FDF2, 0x0803FF30, "callback-record A peripheral dispatch"),
    (0x0803EBF0, 0x0803F0D8, "MSG event routine and selector guards"),
    (0x08062800, 0x08062B00, "candidate Flash table/data region"),
]
for lo, hi, label in windows:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi and x.id:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")

lines += [
    "## Interpretation limits", "",
    "- A raw pointer-like word in Flash is not proof of a callback table; its consumer and record layout must be established.",
    "- A lack of constant-proven stores does not exclude generic memcpy, mutable aliases, DMA, or runtime registration.",
    "- The two-slot scheduler dispatches record+0x14 only after its +0x24 gate; actual runtime slot values are not available from this static pass.",
]
OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}; direct refs={len(refs)}; global accesses={sum(map(len, events.values()))}; table refs={len(data_refs)}.")
