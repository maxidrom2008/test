#!/usr/bin/env python3
"""Focused Thumb call-site and disassembly report for the NDTP -> modem path."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"global-20002c51-trace.md"
ih=IntelHex(str(HEX))
mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
md.detail=True
md.skipdata=True

# Decode only contiguous initialized Flash spans; never bridge HEX holes.
addrs=sorted(a for a in mem if 0x08000000<=a<0x09000000)
runs=[]
if addrs:
    start=prev=addrs[0]
    for a in addrs[1:]:
        if a!=prev+1:
            if prev-start>=8:runs.append((start,prev+1))
            start=a
        prev=a
    if prev-start>=8:runs.append((start,prev+1))

insns=[]
for start,end in runs:
    insns.extend(md.disasm(bytes(mem[a] for a in range(start,end)),start))
insns.sort(key=lambda x:x.address)

targets={
    0x08033EF8:"NAVSCR QUERY formatter",
    0x08034004:"NDTP packet builder",
    0x08043710:"NDTP task/state handler",
    0x08044E24:"task-side transport helper",
    0x08020F0A:"lower-level helper called by task-side transport helper",
    0x0802D90C:"CRC helper called by NAVSCR formatter",
    0x0804E800:"modem TX/command dispatcher",
}
calls=[]
for ins in insns:
    if ins.id==0 or not ins.group(CS_GRP_CALL):
        continue
    for op in ins.operands:
        if op.type==ARM_OP_IMM:
            dst=op.imm & ~1
            if dst in targets:
                calls.append((ins.address,dst,ins.mnemonic+" "+ins.op_str))

lines=[
"# Focused NDTP-to-modem Thumb trace","",
f"- Input: {HEX.name}",
f"- Decoded {len(insns):,} Thumb instructions from {len(runs)} contiguous Flash ranges.",
"- This report lists direct immediate call edges only; indirect calls and runtime branch conditions require separate analysis.","",
"## Direct call sites to known path functions",""
]
for at,dst,txt in calls:
    lines.append(f"- 0x{at:08X} -> 0x{dst:08X} ({targets[dst]}): {txt}")
if not calls:lines.append("- no direct call sites recovered")

# Show focused windows around each known function, full builder/task spans,
# the CIPSEND command setup, and all direct callers of known targets.
windows=set()
for target in targets:
    windows.add((max(0x08000000,target-0x20),target+0x100,targets[target]+" entry"))
windows.update({
    (0x08034004,0x08034220,"NDTP builder full window (includes NAVSCR formatter call)"),
    (0x08043710,0x08043870,"NDTP task/state handler full window"),
    (0x08044E24,0x08044F30,"task-side transport helper and downstream calls"),
    (0x0804E300,0x0804E370,"CIPSEND command setup and modem TX call site"),
    (0x0804E800,0x0804E940,"modem TX/command dispatcher body"),
})
for at,dst,txt in calls:
    windows.add((max(0x08000000,at-0x30),at+0x30,f"call site to {targets[dst]}"))

lines += ["","## Focused disassembly windows",""]
for lo,hi,label in sorted(windows):
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    found=0
    for ins in insns:
        if lo<=ins.address<hi:
            if ins.id==0:lines.append(f"- 0x{ins.address:08X}: <embedded data>")
            else:lines.append(f"- 0x{ins.address:08X}: {ins.mnemonic} {ins.op_str}")
            found+=1
    if not found:lines.append("- no decoded instructions in this range")
    else:
        for ins in insns:
            if lo<=ins.address<hi and ins.id!=0 and ins.group(CS_GRP_CALL):
                dsts=[op.imm & ~1 for op in ins.operands if op.type==ARM_OP_IMM]
                for dst in dsts:
                    label=targets.get(dst,"unclassified direct target")
                    lines.append(f"  - CALL EDGE: 0x{ins.address:08X} -> 0x{dst:08X} ({label})")

lines += ["","## Nearby string references (raw printable strings)",""]
# Report printable NUL-terminated strings close to known modem/NDTP strings.
needles=(b"CIPSEND",b"CIPOPEN",b"NDTP TX",b"NDTP RX",b"TX: ")
for needle in needles:
    hits=[]
    raw=bytes(mem.get(a,0xFF) for a in range(min(addrs),max(addrs)+1))
    base=min(addrs)
    pos=0
    while True:
        pos=raw.find(needle,pos)
        if pos<0:break
        hits.append(base+pos);pos+=1
    for a in hits:
        lines.append(f"- {needle.decode('ascii')}: 0x{a:08X}")
    if not hits:lines.append(f"- {needle.decode('ascii')}: not found")

lines += ["","## Interpretation guardrails","",
          "- A direct BL edge proves a static call reference, not that the branch executes.",
          "- This report does not yet prove that the builder output buffer aliases the buffer passed to CIPSEND.",
          "- Record register arguments, buffer ownership, length propagation, queue operations, and indirect calls before concluding the handoff.",
          "- No firmware bytes are modified."]

# Second pass: dump the complete formatter/builder instructions and both
# string-pointer fields in every 16-byte NAVSCR record. This is diagnostic only.
lines += ["", "## Complete NAVSCR formatter and NDTP builder disassembly", ""]
for lo, hi, label in [
    (0x08033EF8, 0x08033F90, "NAVSCR formatter"),
    (0x08034004, 0x08034220, "NDTP packet builder"),
    (0x08043710, 0x08043870, "NDTP task handler"),
    (0x0803ED00, 0x0803F220, "message-code field writer full routine and continuation"),
    (0x0803ED00, 0x0803F220, "message-code field writer full routine and continuation"),
    (0x0803EFE0, 0x0803F0B0, "message-code field writer"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for ins in insns:
        if lo <= ins.address < hi:
            lines.append(f"- 0x{ins.address:08X}: {ins.mnemonic} {ins.op_str}")

# Decode both string pointer fields (+8 and +12) from the known 2026 table.
FLASH_TABLE = 0x0805C144
lines += ["", "## Both string fields in the 28 NAVSCR records", "",
          "| Code | Record | +8 pointer | +8 text bytes | +12 pointer | +12 text bytes |",
          "|---:|---:|---:|---|---:|---|"]
for i in range(28):
    rec = FLASH_TABLE + i * 16
    vals = []
    for off in (8, 12):
        ptr = sum(mem.get(rec + off + j, 0) << (8*j) for j in range(4))
        raw = []
        for j in range(64):
            b = mem.get(ptr+j)
            if b is None or b == 0:
                break
            raw.append(b)
        # Keep raw bytes visible; no lossy charset assumption.
        vals.append((ptr, bytes(raw).hex(" ")))
    lines.append(f"| {i+1} | 0x{rec:08X} | 0x{vals[0][0]:08X} | {vals[0][1]} | 0x{vals[1][0]:08X} | {vals[1][1]} |")


# Trace every encoded access to the 2026 message-code byte and the old
# 2025 formatter's corresponding context byte. This identifies candidate
# writers/readers without guessing a structure layout.
lines += ["", "## Cross-references to message-code candidate fields", "",
          "- 2026 builder reads the candidate code at [builder_arg0 + 0x5DE] (0x08034032).",
          "- 2025 formatter reads its code at [formatter_arg0 + 0x1E0] (0x08038B4C).",
          "- The scan below lists every decoded memory operand using either displacement;",
          "  register identity is preserved but runtime object identity is not inferred.", ""]
for label, disp in [("2026 +0x5DE", 0x5DE), ("2025 +0x1E0", 0x1E0)]:
    lines.append(f"### {label}")
    hits = []
    source = insns if label.startswith("2026") else []
    if label.startswith("2025"):
        old_hex = IntelHex(str(ROOT / "ASN_GD32F450_rev95_2025-07-14.hex"))
        old_mem = {a: old_hex[a] for a in old_hex.addresses()}
        old_addrs = sorted(a for a in old_mem if 0x08000000 <= a < 0x09000000)
        old_runs = []
        if old_addrs:
            st = pr = old_addrs[0]
            for a in old_addrs[1:]:
                if a != pr + 1:
                    if pr - st >= 8: old_runs.append((st, pr + 1))
                    st = a
                pr = a
            if pr - st >= 8: old_runs.append((st, pr + 1))
        source = []
        for st, en in old_runs:
            source.extend(md.disasm(bytes(old_mem[a] for a in range(st, en)), st))
    for ins in source:
        if ins.id == 0: continue
        if any(op.type == ARM_OP_MEM and op.mem.disp == disp for op in ins.operands):
            hits.append(ins)
    if not hits:
        lines.append("- no exact displacement references found")
    for ins in hits:
        lines.append(f"- 0x{ins.address:08X}: {ins.mnemonic} {ins.op_str}")
    lines.append("")


# Resolve references to the global message/event byte 0x20014960.
# Track MOVW/MOVT-built constants and collect all memory operands using
# a register known to contain this address. Also scan raw Flash for literals.
GLOBAL = 0x20002C51
lines += ["", "## Global candidate source 0x20002C51 cross-references", "",
          "- MOVW/MOVT constant tracking is linear and conservative; register aliases",
          "  and values loaded indirectly from literal pools are reported separately.",
          "- STR* accesses are candidate writes; LDR* accesses are reads.", ""]
consts = {}
global_regs = set()
global_refs = []
for ins in insns:
    if ins.id == 0: continue
    ops = ins.operands
    # Invalidate registers written by ordinary data-processing/load instructions.
    if ins.mnemonic in ("movw", "movt") and len(ops) >= 2 and ops[0].type == 1 and ops[1].type == ARM_OP_IMM:
        reg = ops[0].reg
        imm = ops[1].imm & 0xFFFF
        if ins.mnemonic == "movw":
            consts[reg] = (consts.get(reg, 0) & 0xFFFF0000) | imm
        else:
            consts[reg] = (imm << 16) | (consts.get(reg, 0) & 0xFFFF)
        if consts[reg] == GLOBAL:
            global_regs.add(reg)
        elif reg in global_regs:
            global_regs.remove(reg)
    else:
        # A destination register is operand zero for the common Thumb forms.
        if ops and ops[0].type == 1:
            dst = ops[0].reg
            if ins.mnemonic.startswith(("ldr", "mov", "add", "sub", "adr", "pop", "eor", "orr", "bic")):
                consts.pop(dst, None)
                global_regs.discard(dst)
    for op in ops:
        if op.type == ARM_OP_MEM and op.mem.base in global_regs:
            access = "WRITE" if ins.mnemonic.startswith("str") else ("READ" if ins.mnemonic.startswith("ldr") else "ACCESS")
            global_refs.append((ins.address, access, ins.mnemonic, ins.op_str, op.mem.base))
        elif op.type == ARM_OP_IMM and (op.imm & 0xFFFFFFFF) == GLOBAL:
            global_refs.append((ins.address, "ADDRESS", ins.mnemonic, ins.op_str, 0))

raw_flash = bytes(mem.get(a, 0xFF) for a in range(min(addrs), max(addrs)+1))
literal_hits = []
needle = GLOBAL.to_bytes(4, "little")
p = 0
while True:
    p = raw_flash.find(needle, p)
    if p < 0: break
    literal_hits.append(min(addrs) + p)
    p += 1
lines.append("### Direct/decoded instruction references")
for at, kind, mnemonic, opstr, reg in global_refs:
    lines.append(f"- 0x{at:08X}: {kind}: {mnemonic} {opstr}" + (f" (base register id {reg})" if reg else ""))
if not global_refs:
    lines.append("- No direct references recovered by the instruction scan.")
lines += ["", "### Raw little-endian address literals"]
for at in literal_hits:
    lines.append(f"- 0x{at:08X}: 60 49 01 20")
if not literal_hits:
    lines.append("- No literal address occurrences found.")
lines += ["", "### Disassembly context around decoded references"]
ctx_starts = sorted(set(max(0x08000000, at-0x50) for at, *_ in global_refs))
for lo in ctx_starts:
    hi = lo + 0xB0
    lines.append(f"#### 0x{lo:08X}..0x{hi:08X}")
    for ins in insns:
        if lo <= ins.address < hi:
            lines.append(f"- 0x{ins.address:08X}: {ins.mnemonic} {ins.op_str}")


# Resolve PC-relative literal loads of the 0x20002C51 address, then follow
# the loaded address through local MOV/ADD/SUB aliases to actual accesses.
def read_word(addr):
    if all(a in mem for a in range(addr, addr + 4)):
        return sum(mem[addr + i] << (8 * i) for i in range(4))
    return None

literal_provenance = []
tracked = {}
previous_end = None
for ins in insns:
    if ins.id == 0:
        tracked.clear()
        previous_end = None
        continue
    if previous_end is not None and ins.address != previous_end:
        tracked.clear()
    previous_end = ins.address + ins.size
    ops = ins.operands
    mnemonic = ins.mnemonic.lower()
    if len(ops) >= 2 and ops[0].type == 1:
        dst = ops[0].reg
        if mnemonic == "movw" and ops[1].type == ARM_OP_IMM:
            tracked[dst] = ops[1].imm & 0xFFFF
        elif mnemonic == "movt" and ops[1].type == ARM_OP_IMM and dst in tracked:
            tracked[dst] = ((ops[1].imm & 0xFFFF) << 16) | (tracked[dst] & 0xFFFF)
        elif mnemonic in ("mov", "movs") and ops[1].type == 1 and ops[1].reg in tracked:
            tracked[dst] = tracked[ops[1].reg]
        elif mnemonic.startswith(("add", "sub")) and ops[1].type == 1 and ops[1].reg in tracked and len(ops) >= 3 and ops[2].type == ARM_OP_IMM:
            delta = ops[2].imm
            tracked[dst] = (tracked[ops[1].reg] + (delta if mnemonic.startswith("add") else -delta)) & 0xFFFFFFFF
        elif mnemonic.startswith("ldr") and ops[1].type == ARM_OP_MEM and md.reg_name(ops[1].mem.base).lower() in ("pc", "r15"):
            literal_addr = ((ins.address + 4) & ~3) + ops[1].mem.disp
            value = read_word(literal_addr)
            if value is not None:
                tracked[dst] = value
                if value == GLOBAL:
                    literal_provenance.append((ins.address, literal_addr, value, "LDR literal address"))
        else:
            tracked.pop(dst, None)
    for op in ops:
        if op.type == ARM_OP_MEM and op.mem.base in tracked:
            base = tracked[op.mem.base]
            ea = (base + op.mem.disp) & 0xFFFFFFFF
            if ea == GLOBAL:
                kind = "WRITE" if mnemonic.startswith("str") else "READ" if mnemonic.startswith("ldr") else "ACCESS"
                literal_provenance.append((ins.address, base, ea, kind + ": " + ins.mnemonic + " " + ins.op_str))

lines += ["", "## PC-relative literal provenance for 0x20002C51", ""]
for at, source, value, desc in literal_provenance:
    lines.append(f"- 0x{at:08X}: {desc}; source/value 0x{source:08X} -> 0x{value:08X}")
if not literal_provenance:
    lines.append("- No PC-relative literal load or downstream access proven by this pass.")

OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; {len(calls)} direct calls; global state refs={len(global_refs)}; raw literals={len(literal_hits)}.")
print("Global state refs:", "; ".join(f"0x{at:08X}:{kind}:{mnemonic} {opstr}" for at,kind,mnemonic,opstr,reg in global_refs))
