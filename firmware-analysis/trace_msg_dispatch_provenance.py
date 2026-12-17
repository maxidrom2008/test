#!/usr/bin/env python3
"""Focused static trace for message selector dispatch and callback ownership.

This script distinguishes the global object at 0x200148B4 from unrelated
Flash descriptor records containing the callback pointer 0x08053225.
It does not emulate runtime branches or modify firmware.
"""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "msg-dispatch-provenance.md"

ih = IntelHex(str(HEX))
mem = {a: ih[a] for a in ih.addresses()}
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = True

addrs = sorted(a for a in mem if 0x08000000 <= a < 0x09000000)
runs = []
if addrs:
    start = prev = addrs[0]
    for addr in addrs[1:]:
        if addr != prev + 1:
            if prev - start >= 8:
                runs.append((start, prev + 1))
            start = addr
        prev = addr
    if prev - start >= 8:
        runs.append((start, prev + 1))

ins = []
for start, end in runs:
    ins.extend(md.disasm(bytes(mem[a] for a in range(start, end)), start))
ins.sort(key=lambda x: x.address)

def word(addr):
    if all(a in mem for a in range(addr, addr + 4)):
        return sum(mem[addr + i] << (8 * i) for i in range(4))
    return None

lines = [
    "# Message selector and dispatcher provenance",
    "",
    f"- Firmware: {HEX.name}",
    f"- Decoded Thumb instructions: {len(ins):,}; contiguous Flash ranges: {len(runs)}.",
    "- Scope: static disassembly, direct call/jump references, selected structure words.",
    "- This report does not prove runtime branch execution and does not modify HEX.",
    "",
    "## Direct references to key functions",
    "",
]
targets = {
    0x0802C8CC: "trigger-bit check and event-flag raise",
    0x0803BF06: "set event flag 0x2001EFD1",
    0x0803EBF0: "main event/state handler",
    0x08032FD0: "descriptor dispatcher",
    0x08051FD6: "constructor for global object 0x200148B4",
    0x0804FD5C: "callback stored in global object +0x5C",
    0x08053224: "selector-copy callback",
    0x0804A14C: "sets selector 8 and dispatches descriptor 0x0805C7B8",
    0x08043970: "decrement selector and refresh table pointers",
    0x08035A72: "RTC pending-event gate into MSG routine",
    0x0804F492: "RTC/status callback gate into MSG routine",
    0x08039DC4: "RTC/NMEA validity predicate",
    0x08039DE0: "RTC/NMEA update predicate",
    0x08039B5C: "RTC/clock-state updater containing pending-flag writer",
    0x08039B7A: "RTC pending-flag clear",
    0x08039DBE: "RTC pending-flag writer",
    0x08043710: "NDTP task/state handler (scheduler entry provenance)",
}
refs = {t: [] for t in targets}
for x in ins:
    if x.id == 0 or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)):
        continue
    for op in x.operands:
        if op.type == ARM_OP_IMM:
            dst = op.imm & ~1
            if dst in refs:
                refs[dst].append((x.address, x.mnemonic, x.op_str))
for target, label in targets.items():
    hits = refs[target]
    lines.append(f"### 0x{target:08X} — {label}")
    if hits:
        for src, mnemonic, operands in hits:
            lines.append(f"- 0x{src:08X}: {mnemonic} {operands}")
    else:
        lines.append("- No direct immediate call/jump reference found; indirect/table dispatch remains possible.")
    lines.append("")

lines += [
    "## Provenance of the global object callback",
    "",
    "At 0x08051FD6 the constructor loads the existing object pointer from 0x200148B4, allocates a new 0x64-byte object through 0x080203DC, stores the new pointer back to 0x200148B4, then writes three incoming callback/handler values starting at object+0x58.",
    "At 0x08052018, STM [object+0x58], {r0,r6,r8} stores the callback argument from R1 in object+0x5C (R1 is copied to R6 at 0x08051FE6).",
    "The only direct constructor caller found in the decoded image is 0x0804A17E. Immediately before BL 0x08051FD6 it sets R1=0x0804FD5D and R2=0.",
    "The dispatcher at 0x0805315C loads R4 from 0x200148B4; 0x080531DA loads [R4+0x5C] and 0x080531DE executes BLX. Thus this instance calls 0x0804FD5C, not 0x08053224.",
    "",
    "### Focused disassembly: constructor caller 0x0804A164..0x0804A1A0",
]
for x in ins:
    if 0x0804A164 <= x.address < 0x0804A1A0:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

lines += ["", "### Focused disassembly: constructor 0x08051FD6..0x08052040"]
for x in ins:
    if 0x08051FD6 <= x.address < 0x08052040:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

lines += ["", "### Focused disassembly: dispatcher 0x0805315C..0x080531F4"]
for x in ins:
    if 0x0805315C <= x.address < 0x080531F4:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

lines += ["", "### Focused disassembly: actual callback 0x0804FD5C..0x0804FD92"]
for x in ins:
    if 0x0804FD5C <= x.address < 0x0804FD92:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

lines += [
    "",
    "## Selector update path through 0x08032FD0",
    "",
    "The call site at 0x0804A14C sets 0x20002C51 to 8, passes descriptor address 0x0805C7B8 in R0, and tail-branches to 0x08032FD0. The descriptor's +0x14 word is 0x08043971 (Thumb entry 0x08043970); +0x18 points to 0x0805C874.",
    "The function at 0x08043970 reads 0x20002C51, decrements it (with zero fallback to 7), writes it back, indexes the 16-byte records at 0x0805C144, reads fields +8/+12, and stores the resulting pointers at 0x20002C88/+0x8.",
    "The writer at 0x0803EB5A sets 0x20014960 to 7 in a branch reached after BL 0x0804A14C when byte [0x20014EB8+0x5BA] is zero.",
    "",
    "### Focused disassembly: selector setup 0x0804A128..0x0804A164",
]
for x in ins:
    if 0x0804A128 <= x.address < 0x0804A164:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

lines += ["", "### Focused disassembly: descriptor dispatcher 0x08032FD0..0x0803302A"]
for x in ins:
    if 0x08032FD0 <= x.address < 0x0803302A:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

lines += ["", "### Focused disassembly: selector decrementer 0x08043970..0x080439A6"]
for x in ins:
    if 0x08043970 <= x.address < 0x080439A6:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")


lines += ["", "## Direct caller contexts for NDTP task/state handler", ""]
task_callers = sorted({src for src, _, _ in refs[0x08043710]})
if task_callers:
    for src in task_callers:
        lines.append(f"### Extended caller/function context around 0x{src:08X} (-0x2000..+0x60)")
        for x in ins:
            if src - 0x2000 <= x.address < src + 0x60:
                lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        lines.append("")
        # Candidate function prologues before the callsite. These are leads only:
        # linear Thumb decoding can include literal pools, so verify each via CFG/xrefs.
        candidates = [
            x for x in ins
            if src - 0x2000 <= x.address < src
            and x.mnemonic in ("push", "push.w", "stmdb", "stmdb.w")
            and "r4" in x.op_str
        ]
        lines.append(f"### Candidate prologues before 0x{src:08X} (heuristic; verify control flow)")
        for p in candidates[-24:]:
            incoming = []
            for y in ins:
                if y.address >= p.address:
                    break
                if y.id and (y.group(CS_GRP_CALL) or y.group(CS_GRP_JUMP)):
                    for op in y.operands:
                        if op.type == ARM_OP_IMM and (op.imm & ~1) == p.address:
                            incoming.append(y.address)
            lines.append(f"- 0x{p.address:08X}: {p.mnemonic} {p.op_str}; direct incoming: " +
                         (", ".join(f"0x{a:08X}" for a in incoming) if incoming else "none found"))
            for y in ins:
                if p.address < y.address <= p.address + 0x18:
                    lines.append(f"  - 0x{y.address:08X}: {y.mnemonic} {y.op_str}")
        lines.append("")
else:
    lines.append("- No direct immediate call/jump reference found; task handler may be reached through an indirect call or scheduler table.")
    lines.append("")
lines += ["## Event-handler entry contexts and NDTP task/builder", ""]
# Trace the direct caller of the owner function that supplies R4 to
# 0x08043710. At 0x0804CBB0, R4 is copied from incoming R0.
lines += ["", "## Caller of the NDTP task-handler owner function", ""]
owner_entry = 0x0804CBB0
owner_callers = []
for x in ins:
    if x.id and (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)):
        for op in x.operands:
            if op.type == ARM_OP_IMM and (op.imm & ~1) == owner_entry:
                owner_callers.append(x.address)
lines.append(f"### Direct callers of 0x{owner_entry:08X}")
lines.extend([f"- 0x{a:08X}" for a in owner_callers] or ["- No direct caller found"])
for callsite in owner_callers:
    lines.append(f"### Caller context around 0x{callsite:08X} (-0x180..+0x40)")
    for x in ins:
        if callsite - 0x180 <= x.address < callsite + 0x40:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    candidates = [
        x for x in ins
        if callsite - 0x180 <= x.address < callsite
        and x.mnemonic in ("push", "push.w", "stmdb", "stmdb.w")
    ]
    lines.append("### Candidate prologues before this callsite (heuristic)")
    for p in candidates[-12:]:
        incoming = []
        for y in ins:
            if y.address >= p.address:
                break
            if y.id and (y.group(CS_GRP_CALL) or y.group(CS_GRP_JUMP)):
                for op in y.operands:
                    if op.type == ARM_OP_IMM and (op.imm & ~1) == p.address:
                        incoming.append(y.address)
        lines.append(f"- 0x{p.address:08X}: {p.mnemonic} {p.op_str}; direct incoming: " +
                     (", ".join(f"0x{a:08X}" for a in incoming) if incoming else "none found"))
        for y in ins:
            if p.address < y.address <= p.address + 0x20:
                lines.append(f"  - 0x{y.address:08X}: {y.mnemonic} {y.op_str}")
    lines.append("")
lines.append("### Owner function entry 0x0804CBB0..0x0804CBF0")
for x in ins:
    if 0x0804CBB0 <= x.address < 0x0804CBF0:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines.append("")

lines += ["", "## All decoded accesses to structure field offset +0x5DE", ""]
field_refs = []
for x in ins:
    # Capstone SKIPDATA pseudo-instructions have no operand detail.
    if not x.id:
        continue
    for op in x.operands:
        if op.type == ARM_OP_MEM and op.mem.disp == 0x5DE:
            field_refs.append(x)
            break
if field_refs:
    for x in field_refs:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
else:
    lines.append("- No decoded memory operand with displacement +0x5DE found.")
lines += ["", "## Explicit construction of task object base 0x20015598", ""]
for i, x in enumerate(ins):
    if x.mnemonic == "movw" and "#0x5598" in x.op_str:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        for y in ins[i+1:i+6]:
            lines.append(f"  - 0x{y.address:08X}: {y.mnemonic} {y.op_str}")
lines.append("")

for lo, hi, label in [
    (0x08035A60, 0x08035AB0, "direct branch into event handler from 0x08035A8E"),
    (0x0804F4C0, 0x0804F540, "direct branch into event handler from 0x0804F4FC"),
    (0x0802C8CC, 0x0802C8F4, "trigger-bit check and event-flag raise"),
    (0x0803EAE0, 0x0803EB90, "code-7 producer branch"),
    (0x0803EBF0, 0x0803F080, "main event handler and code-31/range gate"),
    (0x08043710, 0x080437B8, "NDTP task/state handler and builder call"),
    (0x08034004, 0x08034058, "NDTP builder entry and +0x5DE read"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")

lines += ["", "## Descriptor words (little-endian Flash data)", ""]
for base, label, count in [
    (0x0805C304, "descriptor passed by selector-copy callback", 7),
    (0x0805C7B8, "descriptor passed by 0x0804A14C", 7),
    (0x0805C624, "first record in family containing raw 0x08053225 pointers", 7),
]:
    lines.append(f"### {label}: 0x{base:08X}")
    for i in range(count):
        v = word(base + i * 4)
        if v is not None:
            lines.append(f"- +0x{i*4:02X}: 0x{v:08X}")
    lines.append("")

lines += ["## Raw pointer occurrence check", ""]
for value in (0x08053225, 0x0805C624, 0x0805C7B8, 0x0804FD5D, 0x08043711, 0x08043710):
    needle = value.to_bytes(4, "little")
    hits = []
    for addr in addrs:
        if all(a in mem for a in range(addr, addr + 4)):
            if bytes(mem[addr + i] for i in range(4)) == needle:
                hits.append(addr)
    lines.append(f"- 0x{value:08X}: " + (", ".join(f"0x{x:08X}" for x in hits) if hits else "no aligned/raw occurrence"))


lines += ["", "## R4 provenance at NDTP callsite 0x0804E2F0 (static CFG audit)", ""]
lines.append("Function entry 0x0804D190 is directly called from 0x0804D0CE. At entry, R4 is initialized from incoming R1. The caller context shows R1 is copied from R5, and the 0x0804CBB0 entry initially copies incoming R1 to R5; its direct caller at 0x0802DA5E loads R1=0x20014EB8. This is only the entry value: it must not be assumed to persist through the state machine.")
lines.append("")
lines.append("### Instructions in 0x0804D190..0x0804E350 that write R4")
for x in ins:
    if not (0x0804D190 <= x.address < 0x0804E350) or not x.id:
        continue
    writes_r4 = False
    if x.operands and x.operands[0].type == 1 and x.reg_name(x.operands[0].reg) == "r4":
        writes_r4 = x.mnemonic not in ("cmp", "cmn", "tst", "teq")
    if x.mnemonic.startswith("pop") and "r4" in x.op_str:
        writes_r4 = True
    if writes_r4:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines.append("")
for target in (0x0804DF02, 0x0804E030, 0x0804E062, 0x0804E274, 0x0804E2B6, 0x0804E2EE):
    sources = []
    for x in ins:
        if not x.id or not (x.group(CS_GRP_JUMP) or x.group(CS_GRP_CALL)):
            continue
        for op in x.operands:
            if op.type == ARM_OP_IMM and (op.imm & ~1) == target:
                sources.append(x.address)
    lines.append(f"### Direct control-flow references to 0x{target:08X}")
    lines.append(", ".join(f"0x{a:08X}" for a in sources) if sources else "No direct branch/call reference found (fallthrough or indirect entry possible).")
    lines.append("")
lines.append("### R4 value setup around 0x0804DF02..0x0804E2F0")
for x in ins:
    if 0x0804DF02 <= x.address < 0x0804E2F4:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines.append("")

lines += ["", "## RTC/event source windows feeding MSG routine", ""]
for lo, hi, label in [
    (0x0802C8CC, 0x0802C8F4, "optional EFD1 trigger callback and bit-7 gate"),
    (0x08039B50, 0x08039B90, "RTC pending-flag writer at 0x08039B7A"),
    (0x08039DA0, 0x08039E10, "RTC pending-flag writer and validity predicates"),
    (0x08035A60, 0x08035A98, "main-loop RTC pending-event gate"),
    (0x0804F480, 0x0804F510, "second direct MSG-event entry"),
    (0x08058730, 0x08058764, "main-loop calls into NDTP and RTC event gates"),
    (0x0803EF00, 0x0803F080, "event-flag and selector-to-MSG branch"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")

lines += ["", "## Raw Flash pointers to event entry callbacks", ""]
for target in (0x08035A73, 0x0804F493):
    hits = []
    needle = target.to_bytes(4, "little")
    for a in addrs:
        if all((a+j) in mem for j in range(4)) and bytes(mem[a+j] for j in range(4)) == needle:
            hits.append(a)
    lines.append(f"- 0x{target:08X}: " + (", ".join(f"0x{x:08X}" for x in hits) if hits else "no aligned raw Flash occurrence"))
lines += ["", "## RTC state updater and callsites", ""]
for lo, hi, label in [
    (0x08039B5C, 0x08039CD0, "RTC/clock-state updater; includes E274 pending-flag clear and time comparisons"),
    (0x08039D5C, 0x08039E20, "RTC change detector; includes E274 pending-flag set and mode predicate"),
    (0x0804F492, 0x0804F50A, "second event gate and state byte 0x20017920"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")

lines += ["", "## References to RTC updater entry and state byte", ""]
for target in (0x08039B5C, 0x08039DEC, 0x0804F492):
    hits=[]
    for x in ins:
        if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)): continue
        for op in x.operands:
            if op.type == ARM_OP_IMM and (op.imm & ~1) == target: hits.append(x.address)
    lines.append(f"- 0x{target:08X}: " + (", ".join(f"0x{a:08X}" for a in hits) if hits else "no direct call/jump xref"))

lines += ["", "## Flash data words around second event callback references", ""]
for base in (0x0805ECB0, 0x0805ECC0, 0x0805ECD0, 0x0805ECE0):
    lines.append(f"### 0x{base:08X}")
    for off in range(0, 0x30, 4):
        v=word(base+off)
        if v is not None: lines.append(f"- +0x{off:02X}: 0x{v:08X}")
    lines.append("")
lines += ["", "## NMEA record-table address materialization and literal loads", ""]
table_hits = []
for x in ins:
    if not x.id: continue
    m = x.mnemonic.lower()
    if m.startswith("adr") and len(x.operands) >= 2 and x.operands[1].type == ARM_OP_IMM:
        val = x.operands[1].imm & 0xFFFFFFFF
        if 0x0805ECA0 <= val < 0x0805ED20: table_hits.append((x.address, "ADR", val))
    if m.startswith("ldr") and len(x.operands) >= 2 and x.operands[1].type == ARM_OP_MEM and x.reg_name(x.operands[1].mem.base) == "pc":
        lit = ((x.address + 4) & ~3) + x.operands[1].mem.disp
        val = word(lit)
        if val is not None and 0x0805ECA0 <= (val & ~1) < 0x0805ED20: table_hits.append((x.address, f"LDR literal @0x{lit:08X}", val))
for i, x in enumerate(ins[:-1]):
    if x.mnemonic.lower() != "movw" or not x.operands or x.operands[0].type != 1: continue
    rd = x.operands[0].reg; low = next((o.imm & 0xFFFF for o in x.operands[1:] if o.type == ARM_OP_IMM), None)
    if low is None: continue
    for y in ins[i+1:min(i+8, len(ins))]:
        if y.mnemonic.lower() == "movt" and y.operands and y.operands[0].type == 1 and y.operands[0].reg == rd:
            high = next((o.imm & 0xFFFF for o in y.operands[1:] if o.type == ARM_OP_IMM), None)
            if high is not None:
                val = (high << 16) | low
                if 0x0805ECA0 <= val < 0x0805ED20: table_hits.append((x.address, "MOVW/MOVT", val))
            break
for a, kind, val in sorted(set(table_hits)): lines.append(f"- 0x{a:08X}: {kind} -> 0x{val:08X}")
if not table_hits: lines.append("- No direct ADR/literal/MOVW-MOVT table-base materialization found in decoded Flash.")
lines += [
    "",
    "## Interpretation limits and next proof required",
    "",
    "- The global object callback linkage is established for the object stored at 0x200148B4.",
    "- The 0x08053224 pointer family is not linked by this evidence to that object's +0x5C callback. Its table ownership and runtime reachability remain unresolved.",
    "- The selector update path and the code-7 write are statically consistent, but object identity with the NDTP builder's R5 object and runtime ordering are not established.",
    "- Direct caller found: 0x0804E2F0 executes MOV R0,R4 then BL 0x08043710. Next: use the extended caller context to establish where R4 originates (function argument vs derived object), then trace the provenance of that structure pointer and compare with 0x2001DF58.",
]

# Follow-up: NMEA table object and the additional RTC detector caller.
lines += ["", "## NMEA table object / parser-dispatch follow-up", ""]
for lo, hi, label in [
    (0x0804A7EC, 0x0804A8A0, "NMEA object initialization and startup continuation"),
    (0x0804F900, 0x0804FA80, "NMEA table initializer and adjacent parser dispatch helpers"),
    (0x0804FA80, 0x0804FC00, "NMEA parser/dispatcher continuation"),
    (0x08052570, 0x080525D0, "additional RTC change-detector caller context"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")
# Find explicit construction of the NMEA object address and list nearby instructions.
for i, x in enumerate(ins):
    if x.mnemonic.lower() != "movw" or not x.operands or x.operands[0].type != 1:
        continue
    rd = x.operands[0].reg
    low = next((o.imm & 0xFFFF for o in x.operands[1:] if o.type == ARM_OP_IMM), None)
    if low is None:
        continue
    for y in ins[i+1:min(i+8, len(ins))]:
        if y.mnemonic.lower() == "movt" and y.operands and y.operands[0].type == 1 and y.operands[0].reg == rd:
            high = next((o.imm & 0xFFFF for o in y.operands[1:] if o.type == ARM_OP_IMM), None)
            if high is not None and ((high << 16) | low) == 0x2001789C:
                lines.append(f"### NMEA object address materialized at 0x{x.address:08X}")
                for z in ins[max(0, i-4):min(len(ins), i+14)]:
                    lines.append(f"- 0x{z.address:08X}: {z.mnemonic} {z.op_str}")
            break
lines += ["", "## Direct callsites of NMEA setup/dispatch helpers", ""]
for target in (0x0804FA44, 0x0804F90E, 0x0804F492, 0x08039DEC):
    hits = []
    for x in ins:
        if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)):
            continue
        if any(op.type == ARM_OP_IMM and (op.imm & ~1) == target for op in x.operands):
            hits.append(x)
    lines.append(f"### 0x{target:08X}")
    lines.extend([f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}" for x in hits] or ["- No direct call/jump xref"])
    lines.append("")


# Focused follow-up: prove the NMEA parser's receive caller and the RTC
# detector's enclosing function/callback owner; include mode helper consumers.
lines += ["", "## NMEA parser reachability and RTC caller ownership (focused follow-up)", ""]
for lo, hi, label in [
    (0x08051F00, 0x08052620, "RTC detector caller enclosing code and adjacent function boundaries"),
    (0x0804F900, 0x0804FC60, "NMEA parser, table lookup, and byte-stream receive helper"),
    (0x08039F70, 0x0803A000, "TIME mode classification helpers"),
    (0x08042FA0, 0x08043020, "TIME mode read/clamp consumer"),
    (0x08045E70, 0x08045EF0, "TIME mode read consumer"),
    (0x08050620, 0x08050680, "TIME mode passed to formatting/dispatch helper"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")
for target in (0x0804F924, 0x0804FA44, 0x08039F84, 0x08039F9E, 0x080525A8):
    hits = []
    for x in ins:
        if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)):
            continue
        if any(op.type == ARM_OP_IMM and (op.imm & ~1) == target for op in x.operands):
            hits.append(x.address)
    lines.append(f"### Direct call/jump xrefs to 0x{target:08X}")
    lines.append(", ".join(f"0x{a:08X}" for a in hits) if hits else "No direct call/jump xref found; indirect dispatch or data reference remains possible.")
    lines.append("")
for value in (0x0804F925, 0x0804FA45, 0x0802D9B1):
    needle = value.to_bytes(4, "little")
    hits = []
    for a in addrs:
        if all((a+j) in mem for j in range(4)) and bytes(mem[a+j] for j in range(4)) == needle:
            hits.append(a)
    lines.append(f"- Raw Flash occurrences of Thumb pointer 0x{value:08X}: " +
                 (", ".join(f"0x{x:08X}" for x in hits) if hits else "none"))


# Ownership follow-up: locate callers of the RTC/event wrapper and NMEA
# receive setup, and inspect the whole wrapper body around 0x080525A8.
lines += ["", "## RTC/event wrapper and NMEA receive setup ownership", ""]
for lo, hi, label in [
    (0x08052350, 0x080525C0, "complete RTC/event wrapper containing detector call"),
    (0x0804A7C0, 0x0804A8B0, "NMEA receive initialization caller"),
    (0x0804A500, 0x0804A5A0, "NMEA setup caller candidate"),
    (0x080586D0, 0x08058750, "main-loop callsite of NMEA setup thunk"),
    (0x08045420, 0x08045580, "additional ring-buffer object access and RTC/event caller"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")
for target in (0x08052350, 0x0804A7EC, 0x08047238, 0x080525A8, 0x0802D9B0, 0x080444DC, 0x080447B8, 0x08044430, 0x0804441E):
    hits=[]
    for x in ins:
        if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)): continue
        if any(op.type == ARM_OP_IMM and (op.imm & ~1) == target for op in x.operands):
            hits.append(x.address)
    lines.append(f"### Direct call/jump xrefs to 0x{target:08X}")
    lines.append(", ".join(f"0x{a:08X}" for a in hits) if hits else "No direct call/jump xref found.")
    lines.append("")


# Follow-up: identify the producer/owner of the ring buffer consumed by NMEA.
# The setup call at 0x0804A80C passes 0x20000050 as its input-buffer object.
lines += ["", "## NMEA ring-buffer ownership and setup thunk", ""]
for lo, hi, label in [
    (0x0802D980, 0x0802DA90, "setup thunk and neighboring initialization code"),
    (0x0804FA30, 0x0804FB80, "NMEA receive helper and ring-buffer reads"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")
for target in (0x0802D99C, 0x0802D9AC, 0x20000050):
    hits=[]
    for x in ins:
        if not x.id: continue
        if x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP):
            if any(op.type == ARM_OP_IMM and (op.imm & ~1) == target for op in x.operands):
                hits.append((x.address, x.mnemonic, x.op_str))
    lines.append(f"### Direct call/jump references to 0x{target:08X}")
    lines.extend([f"- 0x{a:08X}: {m} {o}" for a,m,o in hits] or ["- No direct call/jump reference found."])
    lines.append("")
# Materialize RAM object addresses with MOVW/MOVT and PC-relative literals.
buffer_hits=[]
for i,x in enumerate(ins):
    if x.mnemonic.lower() == "movw" and x.operands and x.operands[0].type == 1:
        rd=x.operands[0].reg
        low=next((o.imm & 0xFFFF for o in x.operands[1:] if o.type == ARM_OP_IMM),None)
        if low is None: continue
        for y in ins[i+1:min(i+8,len(ins))]:
            if y.mnemonic.lower()=="movt" and y.operands and y.operands[0].type==1 and y.operands[0].reg==rd:
                high=next((o.imm & 0xFFFF for o in y.operands[1:] if o.type==ARM_OP_IMM),None)
                if high is not None and ((high<<16)|low)==0x20000050:
                    buffer_hits.append((x.address,"MOVW/MOVT"))
                break
    if x.mnemonic.lower().startswith("ldr") and len(x.operands)>=2 and x.operands[1].type==ARM_OP_MEM and x.reg_name(x.operands[1].mem.base)=="pc":
        lit=((x.address+4)&~3)+x.operands[1].mem.disp
        val=word(lit)
        if val is not None and (val & ~1)==0x20000050:
            buffer_hits.append((x.address,f"LDR literal @0x{lit:08X}"))
lines.append("### Explicit materializations of ring-buffer object base 0x20000050")
lines.extend([f"- 0x{a:08X}: {kind}" for a,kind in sorted(set(buffer_hits))] or ["- No direct MOVW/MOVT or PC-relative literal materialization found."])
lines.append("")



# Deep follow-up: decode all binary-mode branches and the config setter that
# owns config byte 0x20013E6F ("bin" command in the command table).
lines += ["", "## Binary-mode setter and NDTP task-mode CFG", ""]
for lo, hi, label in [
    (0x08041860, 0x080418B0, "setter for config byte 0x20013E6F"),
    (0x08043710, 0x08043970, "full NDTP task-handler CFG including both TBB switches"),
    (0x08043A4E, 0x08043B20, "mode-1 selector-table updater and adjacent modes"),
    (0x0804F440, 0x0804F470, "task invalidation helper called by bin setter"),
    (0x08058E98, 0x08058F40, "factory defaults for bin and adjacent config fields"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")
for target in (0x080356C4, 0x0803554C, 0x08035814, 0x0803597A, 0x080358BE, 0x08043A52, 0x0804186C, 0x08043710, 0x08034004):
    hits=[]
    for x in ins:
        if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)): continue
        if any(op.type == ARM_OP_IMM and (op.imm & ~1) == target for op in x.operands):
            hits.append((x.address,x.mnemonic,x.op_str))
    lines.append(f"### Direct call/jump references to 0x{target:08X}")
    lines.extend([f"- 0x{a:08X}: {m} {o}" for a,m,o in hits] or ["- No direct call/jump reference found."])
    lines.append("")
for value in (0x0804186D,0x08043A53,0x080356C5,0x0803554D,0x08035815,0x0803597B,0x080358BF):
    needle=value.to_bytes(4,"little")
    hits=[]
    for a in addrs:
        if all((a+j) in mem for j in range(4)) and bytes(mem[a+j] for j in range(4))==needle:
            hits.append(a)
    lines.append(f"- Raw Flash occurrences of Thumb pointer 0x{value:08X}: " + (", ".join(f"0x{x:08X}" for x in hits) if hits else "none"))



# Decode the mode-specific task callbacks selected by the two TBBs in
# 0x08043710; this distinguishes the mode-2 packet builder from other modes.
lines += ["", "## Mode-specific NDTP task callbacks", ""]
for lo, hi, label in [
    (0x08035520, 0x08035620, "mode-0 completion callback"),
    (0x080356C0, 0x08035760, "mode-0 task callback"),
    (0x08035810, 0x080358C0, "mode-1 task callback"),
    (0x080358B8, 0x08035940, "mode-3 task callback"),
    (0x08035928, 0x08035980, "mode-1 completion callback"),
    (0x08035970, 0x08035A20, "mode-2 task callback"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")
for target in (0x0803554C,0x080356C4,0x08035814,0x080358BE,0x08035930,0x0803597A,0x08034004):
    hits=[]
    for x in ins:
        if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)): continue
        if any(op.type == ARM_OP_IMM and (op.imm & ~1) == target for op in x.operands):
            hits.append((x.address,x.mnemonic,x.op_str))
    lines.append(f"### Direct call/jump references to 0x{target:08X}")
    lines.extend([f"- 0x{a:08X}: {m} {o}" for a,m,o in hits] or ["- No direct call/jump reference found; TBB case dispatch may be the entry."])
    lines.append("")



# Trace the two generic indirect-call sites that may own the 0x0805C624
# callback records, and find code-side materialization of menu-tree roots.
lines += ["", "## Generic menu/callback dispatch owner candidates", ""]
for lo, hi, label in [
    (0x080579D8, 0x08057A80, "indirect callback site 0x08057A2E"),
    (0x08057B90, 0x08057CA0, "indirect callback site 0x08057C36"),
    (0x0804BB20, 0x0804BB90, "menu selection increment/refresh callback"),
    (0x08043B48, 0x08043BC0, "menu selection decrement/refresh callback"),
    (0x08053220, 0x08053260, "selector-copy callback and descriptor dispatch"),
]:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo <= x.address < hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")
for target in (0x0805C5F8,0x0805C5DC,0x0805C614,0x0805C630,0x0805C320,0x0805C3E4,0x0805C624):
    hits=[]
    for i,x in enumerate(ins):
        if x.mnemonic.lower()!="movw" or len(x.operands)<2 or x.operands[0].type!=1: continue
        rd=x.operands[0].reg
        low=next((o.imm & 0xFFFF for o in x.operands[1:] if o.type==ARM_OP_IMM),None)
        if low is None: continue
        for y in ins[i+1:min(i+8,len(ins))]:
            if y.mnemonic.lower()=="movt" and y.operands and y.operands[0].type==1 and y.operands[0].reg==rd:
                high=next((o.imm & 0xFFFF for o in y.operands[1:] if o.type==ARM_OP_IMM),None)
                if high is not None and ((high<<16)|low)==target:
                    hits.append((x.address,y.address))
                break
    lines.append(f"### MOVW/MOVT constructions of 0x{target:08X}")
    lines.extend([f"- 0x{a:08X} + 0x{b:08X}" for a,b in hits] or ["- No adjacent MOVW/MOVT construction found."])
    lines.append("")


# Cross-version check: inspect the 2025 image for the same bin-mode byte and
# MSG field offsets. This determines whether the default/mode gate is new.
old_hex = ROOT / "ASN_GD32F450_rev95_2025-07-14.hex"
if old_hex.exists():
    old_ih = IntelHex(str(old_hex))
    old_mem = {a: old_ih[a] for a in old_ih.addresses()}
    old_addrs = sorted(a for a in old_mem if 0x08000000 <= a < 0x09000000)
    old_runs=[]
    if old_addrs:
        st=pr=old_addrs[0]
        for a in old_addrs[1:]:
            if a != pr+1:
                if pr-st >= 8: old_runs.append((st,pr+1))
                st=a
            pr=a
        if pr-st >= 8: old_runs.append((st,pr+1))
    old_ins=[]
    for st,en in old_runs:
        old_ins.extend(md.disasm(bytes(old_mem[a] for a in range(st,en)),st))
    old_ins.sort(key=lambda x:x.address)
    lines += ["", "## 2025-vs-2026 bin/MSG field comparison", "",
              f"- 2025 firmware: {old_hex.name}; decoded Thumb instructions: {len(old_ins):,}.",
              "- Search is by structure offsets, not assumed function addresses; missing hits do not prove the old firmware lacks the field.", ""]
    for disp,label in ((0x1F7,"candidate bin-mode byte (+0x1F7)"),(0x5DE,"candidate MSG byte (+0x5DE)")):
        hits=[]
        for i,x in enumerate(old_ins):
            if x.mnemonic.lower() not in ("strb","strb.w","ldrb","ldrb.w"): continue
            if any(op.type==ARM_OP_MEM and op.mem.disp==disp for op in x.operands):
                hits.append(i)
        lines.append(f"### 2025 accesses to {label}")
        if not hits: lines.append("- No direct offset hit found.")
        for i in hits:
            for x in old_ins[max(0,i-5):min(len(old_ins),i+4)]:
                lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
            lines.append("")
    bin_strings=[]
    for a in old_addrs:
        if bytes(old_mem.get(a+j,0) for j in range(4))==bytes((0x62,0x69,0x6e,0)):
            bin_strings.append(a)
    lines.append("### 2025 bin command-name strings")
    lines.extend([f"- 0x{a:08X}" for a in bin_strings] or ["- No exact bin-NUL string found."])
else:
    lines += ["", "## 2025-vs-2026 bin/MSG field comparison", "", f"- Old image not present at {old_hex}.", ""]


# Show full code windows around every old-image store to config+0x1F7.
if old_hex.exists():
    lines += ["", "## 2025 writes to bin config byte (+0x1F7)", ""]
    stores=[]
    for i,x in enumerate(old_ins):
        if x.mnemonic.lower() not in ("strb","strb.w"): continue
        if any(op.type==ARM_OP_MEM and op.mem.disp==0x1F7 for op in x.operands):
            stores.append(i)
    for i in stores:
        lines.append(f"### Store at 0x{old_ins[i].address:08X}")
        for x in old_ins[max(0,i-18):min(len(old_ins),i+8)]:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        lines.append("")

OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}; direct refs: " + ", ".join(f"{k:08X}={len(v)}" for k,v in refs.items()))
