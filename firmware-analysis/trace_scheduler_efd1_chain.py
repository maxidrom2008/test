#!/usr/bin/env python3
"""Focused scheduler -> EFD1 -> event dispatcher trace; static only."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_OP_MEM, ARM_REG_PC

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "scheduler-efd1-chain.md"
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
for start, end in runs:
    ins.extend(md.disasm(bytes(mem[a] for a in range(start, end)), start))
ins.sort(key=lambda x: x.address)

def read_word(a):
    if all(k in mem for k in range(a, a + 4)):
        return sum(mem[a+i] << (8*i) for i in range(4))
    return None

def fmt(x):
    return f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}"

targets = {
    0x0802C8CC: "task callback stored in slots 8/9",
    0x08023BD0: "shared event/selector dispatcher",
    0x080324C6: "EFD0/F1C3 event flag update",
    0x080536A8: "event descriptor enqueue/reset helper",
    0x08054236: "NDTP +0x5BA state-3 setter",
    0x0803BF06: "EFD1 setter",
}
lines = [
    "# Scheduler / EFD1 event-chain focused trace", "",
    f"- Firmware: {HEX.name}; decoded instructions: {len(ins):,}.",
    "- This report is static disassembly and constant-provenance only; it does not prove runtime execution.", "",
    "## Direct branches/calls to chain targets", ""
]
refs = []
for x in ins:
    if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)):
        continue
    for op in x.operands:
        if op.type == ARM_OP_IMM:
            dst = op.imm & ~1
            if dst in targets:
                refs.append((x.address, dst, x.mnemonic, x.op_str))
for a, dst, m, op in refs:
    lines.append(f"- 0x{a:08X} -> 0x{dst:08X} ({targets[dst]}): {m} {op}")
if not refs:
    lines.append("- none")

lines += ["", "## MOVW/MOVT and literal constructions of relevant globals", ""]
watched = {
    0x20000354: "task table base",
    0x20000168: "scheduler pending byte",
    0x20013C8D: "EFD1 callback gate bit",
    0x2001EFD1: "EFD1 flag",
    0x2001EFD0: "EFD0 flag",
    0x2001F1C3: "F1C3 flag",
    0x20014EB8: "NDTP object base",
    0x20015472: "NDTP +0x5BA state",
    0x20015496: "NDTP MSG field",
}
low = {}
for x in ins:
    if not x.id:
        low.clear()
        continue
    ops = x.operands
    m = x.mnemonic.lower()
    if len(ops) >= 2 and ops[0].type == ARM_OP_REG:
        reg = ops[0].reg
        if m == "movw" and ops[1].type == ARM_OP_IMM:
            low[reg] = ops[1].imm & 0xFFFF
        elif m == "movt" and ops[1].type == ARM_OP_IMM and reg in low:
            value = (low[reg] | ((ops[1].imm & 0xFFFF) << 16)) & 0xFFFFFFFF
            if value in watched:
                lines.append(f"- 0x{x.address:08X}: constructs 0x{value:08X} ({watched[value]})")
            low.pop(reg, None)
        elif m.startswith(("ldr", "mov", "add", "sub", "adr", "eor", "orr", "bic")):
            low.pop(reg, None)

lines += ["", "## Task-table registration and scheduler argument provenance", ""]
for lo, hi, label in [
    (0x08031780, 0x08031830, "configuration-driven task callback registration"),
    (0x08031830, 0x08031860, "task-record periodic callback pass"),
    (0x08031860, 0x08031924, "scheduler task dispatch and callback invocation"),
    (0x0802C880, 0x0802C950, "callback body and adjacent state-3 thunk"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(fmt(x))
    lines.append("")

lines += ["## EFD1 callback downstream chain", ""]
for lo, hi, label in [
    (0x08023B90, 0x08023C30, "shared dispatcher 0x08023BD0"),
    (0x080324A0, 0x08032500, "EFD0/F1C3 flag update 0x080324C6"),
    (0x08053690, 0x080536D8, "event enqueue/reset helper 0x080536A8"),
    (0x0803ED00, 0x0803F220, "event routine and MSG writer gate"),
    (0x08054220, 0x08054260, "NDTP state-3 setter 0x08054236"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(fmt(x))
    lines.append("")

lines += ["## Direct data references in the traced code windows", ""]
windows = [(0x08031780,0x08031924),(0x0802C880,0x0802C950),(0x08023B90,0x08023C30),
           (0x080324A0,0x08032500),(0x08053690,0x080536D8),(0x0803ED00,0x0803F220),
           (0x08054220,0x08054260)]
for x in ins:
    if not any(lo <= x.address < hi for lo,hi in windows) or not x.id:
        continue
    for op in x.operands:
        if op.type != ARM_OP_MEM:
            continue
        base = op.mem.base
        if base == ARM_REG_PC:
            ea = ((x.address + 4) & ~3) + op.mem.disp
            value = read_word(ea)
            if value in watched:
                lines.append(f"- 0x{x.address:08X}: PC literal loads 0x{value:08X} ({watched[value]})")
        for name, addr in watched.items():
            if op.mem.disp == 0 and base == ARM_REG_PC:
                continue
            # Constant-base accesses are separately visible in the disassembly windows;
            # do not guess register provenance here.
lines += [
    "",
    "## Static findings / interpretation",
    "",
    "- Task records have 0x1C-byte stride. The callback pointer 0x0802C8CD is written into slot 8 field +0x18 when the registration routine's preceding condition is negative, and into slot 9 field +0x18 when bit 2 of the config byte at [R0+0x3A9] is set.",
    "- Scheduler's +0x18 callback branch loads the function pointer into R3 and reaches BLX R3 after the task counter threshold. In that branch R0 still points to record+4 (the task counter), not to NDTP base 0x20014EB8.",
    "- Callback 0x0802C8CC ignores that argument. It checks bit 7 of global byte 0x20013C8D; if clear it returns. If set, it sets 0x2001EFD1, updates 0x2001F1C3/0x2001EFD0 through 0x080324C6, calls 0x080536A8, then branches to 0x08023BD0.",
    "- The adjacent thunk 0x0802C88C -> 0x08054236 is distinct from the registered callback 0x0802C8CC. Do not conflate their addresses.",
    "- No claim is made here that the EFD1 chain writes NDTP +0x5BA or MSG. Inspect the downstream dispatcher/event routine before drawing that conclusion.",
    "- No firmware bytes are modified.",
]
OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}; {len(refs)} direct control-flow references to chain targets.")
