#!/usr/bin/env python3
"""Trace the callback store at 0x0804E7E4 and its dispatch-table provenance."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "ndtp-callback-registration.md"
STORE = 0x0804E7E4
ENTRY = 0x0804E714
DATA_TARGET = 0x0804E668
OBJECT = 0x20014EB8
FIELD = OBJECT + 0x5C0
GLOBAL_CB = 0x200160D0

ih = IntelHex(str(HEX))
mem = {a: ih[a] for a in ih.addresses()}
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = True

flash = sorted(a for a in mem if 0x08000000 <= a < 0x09000000)
runs = []
if flash:
    lo = prev = flash[0]
    for a in flash[1:]:
        if a != prev + 1:
            if prev - lo >= 8:
                runs.append((lo, prev + 1))
            lo = a
        prev = a
    if prev - lo >= 8:
        runs.append((lo, prev + 1))

ins = []
for lo, hi in runs:
    ins.extend(md.disasm(bytes(mem[a] for a in range(lo, hi)), lo))
ins.sort(key=lambda x: x.address)

def imm(x):
    return next((o.imm & 0xFFFFFFFF for o in x.operands if o.type == ARM_OP_IMM), None)

def rn(reg):
    return md.reg_name(reg).lower()

def word(addr):
    if all(a in mem for a in range(addr, addr + 4)):
        return sum(mem[addr+i] << (8*i) for i in range(4))
    return None

lines = [
    "# NDTP callback registration candidate",
    "",
    f"- Firmware: {HEX.name}",
    f"- Candidate store: 0x{STORE:08X}",
    f"- Decoded function entry: 0x{ENTRY:08X}",
    f"- NDTP object candidate: 0x{OBJECT:08X}; callback field candidate: 0x{FIELD:08X}",
    f"- Global dispatch pointer read at entry: 0x{GLOBAL_CB:08X}",
    "- Static report only; no runtime execution and no HEX modification.",
    "",
    "## Direct call/jump references to function entry and nearby data target",
    ""
]
for target in (ENTRY, DATA_TARGET):
    refs = []
    for x in ins:
        if not x.id:
            continue
        if any(op.type == ARM_OP_IMM and (op.imm & ~1) == target for op in x.operands):
            refs.append(x)
    lines.append(f"### 0x{target:08X}")
    if refs:
        for x in refs:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    else:
        lines.append("- no direct immediate references found")

lines += ["", "## Literal loads and aligned Flash words referring to function entry", ""]
literal_refs = []
for x in ins:
    if not x.id or not x.mnemonic.lower().startswith("ldr") or len(x.operands) < 2:
        continue
    mo = x.operands[1]
    if mo.type != ARM_OP_MEM or rn(mo.mem.base) not in ("pc", "r15"):
        continue
    lit = ((x.address + 4) & ~3) + mo.mem.disp
    value = word(lit)
    if value is not None and (value & ~1) == ENTRY:
        literal_refs.append((x.address, lit, value))
for a, lit, value in literal_refs:
    lines.append(f"- LDR at 0x{a:08X}: literal 0x{lit:08X}=0x{value:08X}")
if not literal_refs:
    lines.append("- no PC-relative literal load to this entry found")

aligned = []
for a in flash:
    if a & 3:
        continue
    value = word(a)
    if value is not None and (value & ~1) == ENTRY:
        aligned.append((a, value))
for a, value in aligned:
    lines.append(f"- aligned Flash word 0x{a:08X}=0x{value:08X}")
if not aligned:
    lines.append("- no aligned Flash pointer word found")

lines += ["", "## Function entry and callback-store path", ""]
for x in ins:
    if ENTRY <= x.address <= 0x0804E7F8 and x.id:
        mark = "  <== callback store" if x.address == STORE else ""
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}{mark}")

lines += [
    "",
    "## Register provenance established at the entry",
    "",
    "- 0x0804E714 saves R4-R8/LR.",
    "- 0x0804E728: MOV R6,R3; 0x0804E72A: MOV R5,R2; 0x0804E72C: MOV R4,R1.",
    "- Therefore, at 0x0804E7E4, R4 derives from the function's incoming R1 and R5 derives from incoming R2, subject to the intervening instructions shown above.",
    "- 0x0804E720 loads a dispatch pointer from [0x200160D0]; when nonzero, 0x0804E734 performs MOV PC,R0. The destination is runtime RAM state and is not identified here.",
    "- The callback candidate path computes R5 from the incoming R2 table pointer and an index, loads [R5+8], then stores that word to [R4+0x5C0].",
    "- This does not yet prove incoming R1 equals 0x20014EB8; it only proves that the writer's destination is the object pointer passed in R1.",
    "",
    "## All decoded stores using displacement +0x5C0",
    ""
]
hits = []
for x in ins:
    if not x.id:
        continue
    if any(op.type == ARM_OP_MEM and op.mem.disp == 0x5C0 and x.mnemonic.lower().startswith(("str", "stm")) for op in x.operands):
        hits.append(x)
for x in hits:
    lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
if not hits:
    lines.append("- none")

lines += ["", "## Materializations and accesses to global dispatch pointer 0x200160D0", ""]
global_sites = []
for i, x in enumerate(ins):
    if not x.id or x.mnemonic.lower() != "movw" or len(x.operands) < 2 or x.operands[0].type != ARM_OP_REG:
        continue
    if imm(x) != (GLOBAL_CB & 0xFFFF):
        continue
    reg = rn(x.operands[0].reg)
    mt = None
    for y in ins[i+1:i+5]:
        if y.address > x.address + 12:
            break
        if y.id and y.mnemonic.lower() == "movt" and y.operands and y.operands[0].type == ARM_OP_REG and rn(y.operands[0].reg) == reg and imm(y) == (GLOBAL_CB >> 16):
            mt = y
            break
    if mt is None:
        continue
    uses = []
    aliases = {reg}
    for y in ins[i+1:i+100]:
        if not y.id or y.address - mt.address > 0x100:
            break
        ops = y.operands
        if ops and ops[0].type == ARM_OP_REG and y.mnemonic.lower().startswith("mov") and len(ops) > 1 and ops[1].type == ARM_OP_REG and rn(ops[1].reg) in aliases:
            aliases.add(rn(ops[0].reg))
        for op in ops:
            if op.type == ARM_OP_MEM and rn(op.mem.base) in aliases:
                uses.append(y)
                break
        if y.group(CS_GRP_JUMP) and not y.mnemonic.lower().startswith(("bne", "beq", "bhi", "blo", "bgt", "blt", "bge", "ble", "bpl", "bmi", "bvc", "bvs", "cbz", "cbnz")):
            break
    global_sites.append((x.address, mt.address, uses))
for start, mt, uses in global_sites:
    lines.append(f"- Base materialized at 0x{start:08X}/0x{mt:08X}")
    for y in uses:
        lines.append(f"  - 0x{y.address:08X}: {y.mnemonic} {y.op_str}")
if not global_sites:
    lines.append("- no MOVW/MOVT materialization pair found")

lines += [
    "",
    "## Interpretation and next proof",
    "",
    "- 0x0804E7E4 is a genuine store to [R4+0x5C0] from a callback-like pointer loaded at [R5+8].",
    "- The function's R4 is the incoming R1; thus the decisive missing evidence is the caller/indirect dispatch context that supplies R1 and R2.",
    "- The apparent branch target 0x0804E668 is inside a data/literal region in the linear decode; the actual PUSH prologue begins at 0x0804E714. Do not treat 0x0804E668 as the function entry.",
    "- The global dispatch pointer 0x200160D0 controls an indirect MOV PC,R0; find its writers and runtime target to recover the caller path.",
    "- No firmware bytes are modified."
]

# Trace the callback selected by table entry 8 and the helper it invokes.
HELPER = 0x08020630
CALLBACK = 0x0804AF72
TABLE_ENTRY = 0x0805E260
lines += ["", "## Candidate callback record: table 0x0805E260, dynamic index 0", ""]
for off in (0, 4, 8, 12, 16):
    lines.append(f"- 0x{TABLE_ENTRY+off:08X}: 0x{word(TABLE_ENTRY+off):08X}")
lines += ["", "## Candidate callback bodies (fixed windows; CFG boundaries still to be confirmed)", ""]
for callback in (0x0804AC34, 0x0804AF54, 0x0804AEFC, 0x0804AF72):
    lines.append(f"### Callback entry 0x{callback:08X}")
    for x in ins:
        if callback <= x.address < callback + 0x50 and x.id:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += ["", "## Other function-pointer handlers in table columns +0x00, +0x0C and +0x10", ""]
for handler in (0x08041678, 0x08051F8A, 0x08051FAC, 0x08044FBA, 0x08044FAA):
    lines.append(f"### Handler entry 0x{handler:08X} (fixed 0xA0-byte window)")
    for x in ins:
        if handler <= x.address < handler + 0xA0 and x.id:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

lines += ["", "## Formatter lower-level helpers", ""]
for helper_target in (0x0802161E, 0x08021644):
    lines.append(f"### Helper entry 0x{helper_target:08X} (up to 0x60 bytes)")
    for x in ins:
        if helper_target <= x.address < helper_target + 0x60 and x.id:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += ["", "### Direct callsites of helper 0x08020630", ""]
helper_calls = [x for x in ins if x.id and x.group(CS_GRP_CALL) and imm(x) == HELPER]
for x in helper_calls:
    lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += ["", "### Helper disassembly", ""]
helper_start = next((i for i, x in enumerate(ins) if x.address == HELPER), None)
if helper_start is None:
    lines.append("- helper entry not decoded")
else:
    for x in ins[helper_start:]:
        if not x.id:
            continue
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        if x.address > HELPER and (x.mnemonic.lower() in ("bx", "pop") and ("lr" in x.op_str or "pc" in x.op_str)):
            break
        if x.address >= HELPER + 0x100:
            break
lines += ["", "### Constant data passed by callback 0x0804AF72", ""]
const = bytearray()
for a in range(0x080609B4, 0x080609F4):
    if a not in mem or mem[a] == 0:
        break
    const.append(mem[a])
lines.append(f"- 0x080609B4 bytes: {const.hex(' ')}")
lines.append(f"- ASCII: {const.decode('ascii', errors='replace')!r}")


# Decode the separate input-command dispatch tables used by 0x0804AFC0.
CMD_NAMES = 0x0805D9EC
CMD_HANDLERS = 0x0805DADC
CMD_COUNT = 60
lines += ["", "## Input-command dispatch tables (60 parallel entries)", ""]
cmd_targets = {}
for idx in range(CMD_COUNT):
    np = word(CMD_NAMES + idx * 4)
    hp = word(CMD_HANDLERS + idx * 4)
    name = ""
    if np:
        p = np & ~1
        raw = bytearray()
        for a in range(p, p + 64):
            if a not in mem or mem[a] == 0:
                break
            raw.append(mem[a])
        name = raw.decode("ascii", errors="replace")
    entry = (hp & ~1) if hp else 0
    lines.append(f"- index {idx:02d}: name_ptr=0x{np:08X} name={name!r}; handler_ptr=0x{hp:08X}; entry=0x{entry:08X}")
    if entry:
        cmd_targets.setdefault(entry, []).append(idx)

by_addr = {x.address: x for x in ins if x.id}
switch_tables = {}
def walk_cfg(entry, limit=120):
    todo = [entry]
    seen = set()
    body = []
    local_switches = {}
    while todo and len(body) < limit:
        pc = todo.pop(0)
        while pc in by_addr and pc not in seen and len(body) < limit:
            x = by_addr[pc]
            seen.add(pc)
            body.append(x)
            nxt = x.address + x.size
            mn = x.mnemonic.lower()
            if mn in ("bx", "pop", "pop.w") and ("lr" in x.op_str or "pc" in x.op_str):
                break
            if mn == "bx" or mn == "mov" and x.op_str.startswith("pc,"):
                break
            if x.group(CS_GRP_CALL):
                pc = nxt
                continue
            if mn in ("tbb", "tbh"):
                # Thumb TBB/TBH table entries are unsigned offsets scaled by 2 from PC.
                scale = 1 if mn == "tbb" else 2
                table_base = x.address + 4
                case_count = 64
                for prev in reversed(ins):
                    if prev.address >= x.address:
                        continue
                    if x.address - prev.address > 0x20:
                        break
                    if prev.mnemonic.lower().startswith("cmp"):
                        immed = [o.imm for o in prev.operands if o.type == ARM_OP_IMM]
                        if immed and 0 <= immed[-1] < 128:
                            case_count = immed[-1] + 1
                        break
                targets = []
                for idx in range(case_count):
                    a = table_base + idx * scale
                    if scale == 1:
                        off = mem.get(a)
                    else:
                        off = (mem.get(a, 0) | (mem.get(a + 1, 0) << 8))
                    if off is None:
                        continue
                    target = table_base + 2 * off
                    if 0x08000000 <= target < 0x09000000:
                        targets.append(target)
                        todo.append(target)
                local_switches[x.address] = targets
                break
            if x.group(CS_GRP_JUMP):
                target = next((o.imm & 0xFFFFFFFF for o in x.operands if o.type == ARM_OP_IMM), None)
                conditional = mn.startswith(("beq","bne","bhi","blo","bhs","bls","bgt","blt","bge","ble","bpl","bmi","bvc","bvs","cbz","cbnz"))
                if target is not None and 0x08000000 <= (target & ~1) < 0x09000000:
                    todo.append(target & ~1)
                if conditional:
                    pc = nxt
                    continue
                break
            pc = nxt
    switch_tables[entry] = local_switches
    return sorted(body, key=lambda x: x.address)

lines += ["", "## Callback target installed by command handler 0x08053A88", ""]
lines.append("- 0x08053AA8 stores Thumb pointer 0x08053AB1 into [object+0x5C0]; the callback entry is 0x08053AB0.")
cb_body = walk_cfg(0x08053AB0, limit=300)
for x in cb_body:
    lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines.append("Stores with displacement >= 0x500:")
cb_stores = []
for x in cb_body:
    if x.mnemonic.lower().startswith(("str","stm")):
        for op in x.operands:
            if op.type == ARM_OP_MEM and op.mem.disp >= 0x500:
                cb_stores.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines.extend([f"- {s}" for s in cb_stores] or ["- none"])
lines.append("Direct/indirect calls:")
cb_calls = [f"0x{x.address:08X}: {x.mnemonic} {x.op_str}" for x in cb_body if x.group(CS_GRP_CALL)]
lines.extend([f"- {s}" for s in cb_calls] or ["- none"])

lines += ["", "## Callback helper CFG traces", ""]
for helper_target in (0x080536A8, 0x0803AEE2, 0x08054C40, 0x080502CC):
    helper_body = walk_cfg(helper_target, limit=180)
    lines.append(f"### Helper 0x{helper_target:08X}; decoded CFG instructions={len(helper_body)}")
    helper_stores = []
    helper_calls = []
    for x in helper_body:
        if x.mnemonic.lower().startswith(("str","stm")):
            for op in x.operands:
                if op.type == ARM_OP_MEM and op.mem.disp >= 0x500:
                    helper_stores.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        if x.group(CS_GRP_CALL):
            helper_calls.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("Stores with displacement >= 0x500:")
    lines.extend([f"- {s}" for s in helper_stores] or ["- none"])
    lines.append("Calls:")
    lines.extend([f"- {s}" for s in helper_calls] or ["- none"])
    lines.append("Entry/CFG instructions:")
    lines.extend([f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}" for x in helper_body[:100]])

lines += ["", "## NDTP task-slot callback initialization paths", ""]
for fn in (0x0804D190, 0x080539C4, 0x08048D34, 0x0804B36C, 0x0804CBB0, 0x0804AFC0):
    body = walk_cfg(fn, limit=1000 if fn in (0x0804D190, 0x08048D34) else 240)
    lines.append(f"### Function 0x{fn:08X}; decoded CFG instructions={len(body)}")
    slot_stores = []
    calls = []
    for x in body:
        if x.mnemonic.lower().startswith(("str","stm")):
            for op in x.operands:
                if op.type == ARM_OP_MEM and op.mem.disp in (0x8, 0x14, 0x20, 0x60, 0x64):
                    slot_stores.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        if x.group(CS_GRP_CALL):
            calls.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("Stores to slot/cursor offsets +0x08/+0x14/+0x20/+0x60/+0x64:")
    lines.extend([f"- {s}" for s in slot_stores] or ["- none"])
    lines.append("Calls:")
    lines.extend([f"- {s}" for s in calls] or ["- none"])
    if switch_tables.get(fn):
        for sw, targets in switch_tables[fn].items():
            lines.append(f"TBH/TBB at 0x{sw:08X}: {len(targets)} case targets")
            lines.extend([f"- case {n}: 0x{t:08X}" for n, t in enumerate(targets)])
    lines.append("Entry instructions:")
    lines.extend([f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}" for x in body[:36]])

lines += ["", "## Dynamic state labels stored in global dispatch pointer 0x200160D0", ""]
state_targets = set()
for a in range(0x0804DF74, 0x0804E030, 4):
    v = word(a)
    target = v & ~1
    if 0x0804D000 <= target < 0x0804E600:
        state_targets.add(target)
lines.append(f"Literal-pool state targets found: {len(state_targets)}")
for target in sorted(state_targets):
    body = walk_cfg(target, limit=360)
    calls = []
    object_stores = []
    indirect = []
    for x in body:
        if x.group(CS_GRP_CALL):
            calls.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        if x.mnemonic.lower().startswith(("str","stm")):
            for op in x.operands:
                if op.type == ARM_OP_MEM and op.mem.base and md.reg_name(op.mem.base) == "r4":
                    if op.mem.disp in (0x5DE,0x5BA,0x5BC,0x5C0,0x60,0x64):
                        object_stores.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        if x.mnemonic.lower() in ("mov","mov.w") and x.op_str.startswith("pc,"):
            indirect.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        if x.mnemonic.lower() in ("bx","blx") and x.op_str not in ("lr",):
            indirect.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append(f"### State target 0x{target:08X}; CFG instructions={len(body)}")
    lines.append("Stores through R4=OBJECT to tracked fields:")
    lines.extend([f"- {s}" for s in object_stores] or ["- none"])
    lines.append("Calls:")
    lines.extend([f"- {s}" for s in calls] or ["- none"])
    lines.append("Indirect control transfers:")
    lines.extend([f"- {s}" for s in indirect] or ["- none"])
    lines.append("Entry instructions:")
    lines.extend([f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}" for x in body[:12]])

lines += ["", "## State-machine helper CFG traces", ""]
for helper_target in (0x080432E4, 0x0804A7AA, 0x0804ACAE, 0x08042416, 0x08055CD2, 0x08055A5C, 0x08055C0C, 0x08051FB4, 0x08039F84, 0x08039F9E, 0x080368A8, 0x0802DB0A, 0x0804B36C, 0x0804E800, 0x0804B084, 0x08043710):
    helper_body = walk_cfg(helper_target, limit=240)
    stores = []
    calls = []
    for x in helper_body:
        if x.mnemonic.lower().startswith(("str","stm")):
            for op in x.operands:
                if op.type == ARM_OP_MEM and (op.mem.disp >= 0x500 or helper_target in (0x08055A5C,0x08055C0C)):
                    stores.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        if x.group(CS_GRP_CALL):
            calls.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append(f"### Helper 0x{helper_target:08X}; CFG instructions={len(helper_body)}")
    lines.append("Stores with displacement >= 0x500:")
    lines.extend([f"- {s}" for s in stores] or ["- none"])
    lines.append("Calls:")
    lines.extend([f"- {s}" for s in calls] or ["- none"])
    lines.append("Entry instructions:")
    trace_body = helper_body if helper_target in (0x08055A5C,0x08055C0C) else helper_body[:24]
    lines.extend([f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}" for x in trace_body])

lines += ["", "## Direct caller contexts for indexed object writer/helper and index-provider functions", ""]
for i, x in enumerate(ins):
    if not x.id:  # Capstone SKIPDATA pseudo-instruction has no groups/operands
        continue
    target = next((op.imm & 0xFFFFFFFF for op in x.operands if op.type == ARM_OP_IMM), None) if x.group(CS_GRP_CALL) else None
    if target in (0x08055CD2, 0x08055A5C, 0x08041FD0, 0x08041F92, 0x0804B36C, 0x0804E800):
        lines.append(f"### Caller 0x{x.address:08X} -> 0x{target:08X}")
        for y in ins[max(0,i-24):min(len(ins),i+8)]:
            lines.append(f"- 0x{y.address:08X}: {y.mnemonic} {y.op_str}")

lines += ["", "## Secondary callback dispatch table 0x0805ED4C (53 entries, stride 0x0C)", ""]
SECONDARY_TABLE = 0x0805ED4C
SECONDARY_COUNT = 53
secondary_targets = {}
for idx in range(SECONDARY_COUNT):
    base = SECONDARY_TABLE + idx * 0x0C
    np = word(base)
    hp = word(base + 4)
    match = word(base + 8)
    name = ""
    if np:
        p = np & ~1
        raw = bytearray()
        for a in range(p, p + 64):
            if a not in mem or mem[a] == 0:
                break
            raw.append(mem[a])
        name = raw.decode("ascii", errors="replace")
    entry = (hp & ~1) if hp else 0
    lines.append(f"- index {idx:02d}: name_ptr=0x{np:08X} name={name!r}; handler_ptr=0x{hp:08X}; match=0x{match:08X}; entry=0x{entry:08X}")
    if entry:
        secondary_targets.setdefault(entry, []).append(idx)

lines += ["", "## Secondary callback handler CFG summaries (R0 is parsed stack buffer)", ""]
for entry, indices in sorted(secondary_targets.items()):
    body = walk_cfg(entry, limit=120)
    stores = []
    calls = []
    msg_stores = []
    for x in body:
        if x.group(CS_GRP_CALL):
            calls.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
        if x.mnemonic.lower().startswith(("str","stm")):
            for op in x.operands:
                if op.type == ARM_OP_MEM:
                    if op.mem.disp >= 0x500:
                        stores.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
                    if op.mem.disp == 0x5DE:
                        msg_stores.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append(f"### Handler 0x{entry:08X}; table indices {indices}; decoded CFG instructions={len(body)}")
    if msg_stores:
        lines.append("**DIRECT +0x5DE STORE CANDIDATE**")
    lines.append("Stores with displacement >= 0x500:")
    lines.extend([f"- {s}" for s in stores] or ["- none"])
    lines.append("Calls:")
    lines.extend([f"- {s}" for s in calls] or ["- none"])
    lines.append("Entry instructions:")
    lines.extend([f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}" for x in body[:20]])
    if msg_stores:
        lines.extend([f"- MSG store: {s}" for s in msg_stores])

lines += ["", "## Command handler CFG summaries", ""]
for entry, indices in sorted(cmd_targets.items()):
    body = walk_cfg(entry)
    stores = []
    calls = []
    msg_stores = []
    for x in body:
        if x.group(CS_GRP_CALL):
            target = imm(x)
            calls.append(f"0x{x.address:08X} {x.mnemonic} {x.op_str}" + (f" -> 0x{target:08X}" if target is not None else ""))
        if x.mnemonic.lower().startswith(("str","stm")):
            for op in x.operands:
                if op.type == ARM_OP_MEM:
                    disp = op.mem.disp
                    if disp >= 0x500:
                        stores.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
                    if disp == 0x5DE:
                        msg_stores.append(f"0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append(f"### Handler 0x{entry:08X}; table indices {indices}; decoded CFG instructions={len(body)}")
    if msg_stores:
        lines.append("**DIRECT +0x5DE STORE CANDIDATE**")
    lines.append("Stores with displacement >= 0x500:")
    lines.extend([f"- {s}" for s in stores] or ["- none"])
    lines.append("Direct/indirect calls:")
    lines.extend([f"- {s}" for s in calls] or ["- none"])
    lines.append("Entry instructions:")
    lines.extend([f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}" for x in body[:18]])
    if msg_stores:
        lines.append("MSG displacement stores:")
        lines.extend([f"- {s}" for s in msg_stores])

# Print direct caller instruction windows so R1/R2 can be recovered at each registration call.
lines += ["", "## Direct caller contexts for registration entry 0x0804E714", ""]
for i, x in enumerate(ins):
    if not x.id or not x.group(CS_GRP_CALL):
        continue
    target = imm(x)
    if target is None or (target & ~1) != ENTRY:
        continue
    lines.append(f"### Callsite 0x{x.address:08X} -> 0x{ENTRY:08X}")
    for y in ins[max(0, i-28):min(len(ins), i+10)]:
        lines.append(f"- 0x{y.address:08X}: {y.mnemonic} {y.op_str}")

# Separate stores to the dispatch-global from all discovered local base materializations.
lines += ["", "## Candidate writers of global dispatch pointer 0x200160D0", ""]
global_writers = []
for start, mt, uses in global_sites:
    stores = [y for y in uses if y.mnemonic.lower().startswith(("str", "stm"))]
    for y in stores:
        global_writers.append((start, mt, y))
        lines.append(f"- base pair 0x{start:08X}/0x{mt:08X}; store 0x{y.address:08X}: {y.mnemonic} {y.op_str}")
if not global_writers:
    lines.append("- no local store through a materialized 0x200160D0 base found by this heuristic")
lines += ["", "### Context around candidate global-pointer stores", ""]
for start, mt, y in global_writers:
    idx = next((i for i, z in enumerate(ins) if z.address == y.address), None)
    if idx is None:
        continue
    lines.append(f"#### Store at 0x{y.address:08X}")
    for z in ins[max(0, idx-12):min(len(ins), idx+7)]:
        lines.append(f"- 0x{z.address:08X}: {z.mnemonic} {z.op_str}")


# Inspect the actual slot payload addresses consumed by NDTP task handler.
lines += ["", "## Focused NDTP task-slot payload trace", ""]
for center in (0x0804E2C2, 0x0804E3A0, 0x0804E4A2, 0x0804E4CE, 0x08043710, 0x08043734, 0x0804373A, 0x0804380A, 0x08043814, 0x08043826, 0x0804383C, 0x08043840, 0x08043860, 0x0804386E, 0x080438E8):
    idx = next((i for i, z in enumerate(ins) if z.address == center), None)
    if idx is None:
        continue
    lines.append(f"### Instruction window around 0x{center:08X}")
    for z in ins[max(0, idx-10):min(len(ins), idx+18)]:
        lines.append(f"- 0x{z.address:08X}: {z.mnemonic} {z.op_str}")

for sw, targets in switch_tables.get(0x08043710, {}).items():
    lines.append(f"### NDTP task handler switch at 0x{sw:08X}: {len(targets)} case targets")
    lines.extend([f"- case {n}: 0x{t:08X}" for n, t in enumerate(targets)])

for fn in (0x0804D190, 0x08043710):
    body = walk_cfg(fn, limit=1200 if fn == 0x0804D190 else 240)
    lines.append(f"### Slot-payload stores in CFG rooted at 0x{fn:08X}")
    payload_stores = []
    for z in body:
        if not z.mnemonic.lower().startswith(("str", "stm")):
            continue
        for op in z.operands:
            if op.type == ARM_OP_MEM and op.mem.disp in (0x8, 0x10, 0x14, 0x1C, 0x20, 0x28, 0x5DE, 0x60, 0x64):
                payload_stores.append(f"0x{z.address:08X}: {z.mnemonic} {z.op_str}")
    lines.extend([f"- {s}" for s in payload_stores] or ["- none"])

OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}; entry literal refs={len(literal_refs)}; aligned refs={len(aligned)}; +0x5C0 stores={len(hits)}; global refs={len(global_sites)}")
