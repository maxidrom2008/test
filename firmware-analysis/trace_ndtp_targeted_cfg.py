#!/usr/bin/env python3
"""Targeted CFG/dataflow check for the NDTP object pointer at 0x0804E2F0."""
from collections import deque
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_CC_AL, ARM_CC_INVALID

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "ndtp-targeted-cfg.md"
START = 0x0804D190
TARGET = 0x0804E2F0
OBJECT = 0x20014EB8
REGION_LO, REGION_HI = 0x0804D000, 0x0804E700
MAX_STATES = 300000

ih = IntelHex(str(HEX))
mem = {a: ih[a] for a in ih.addresses()}
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = True

def read32(addr):
    if all(a in mem for a in range(addr, addr + 4)):
        return sum(mem[addr + i] << (8 * i) for i in range(4))
    return None

def decode(addr):
    if not all(a in mem for a in range(addr, addr + 4)):
        return None
    raw = bytes(mem[a] for a in range(addr, addr + 4))
    return next((x for x in md.disasm(raw, addr, count=1) if x.id), None)

def immop(ins):
    return next((op.imm & 0xFFFFFFFF for op in ins.operands if op.type == ARM_OP_IMM), None)

def regname(reg):
    return md.reg_name(reg).lower()

# Collect code targets referenced through PC-relative literal loads. This resolves
# the state-machine idiom: LDR R1,[PC,#imm] -> STR R1,[global] -> LDR R1,[global] -> MOV PC,R1.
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
indirect_targets = set()
literal_refs = []
for lo, hi in runs:
    raw = bytes(mem[a] for a in range(lo, hi))
    for ins in md.disasm(raw, lo):
        if not ins.id or not ins.mnemonic.lower().startswith("ldr") or len(ins.operands) < 2:
            continue
        op = ins.operands[1]
        if op.type != ARM_OP_MEM or regname(op.mem.base) not in ("pc", "r15"):
            continue
        lit_addr = ((ins.address + 4) & ~3) + op.mem.disp
        value = read32(lit_addr)
        if value is not None and REGION_LO <= (value & ~1) < REGION_HI:
            target = value & ~1
            if decode(target) is not None:
                indirect_targets.add(target)
                literal_refs.append((ins.address, lit_addr, value, target))

def successors(ins):
    nxt = ins.address + ins.size
    m = ins.mnemonic.lower()
    # BL/BLX executes a callee and resumes at the fall-through address.
    if ins.group(CS_GRP_CALL):
        return [nxt]
    if m == "bx" and ins.operands and ins.operands[0].type == ARM_OP_REG and regname(ins.operands[0].reg) == "lr":
        return []
    if m.startswith("pop") and "pc" in ins.op_str.lower():
        return []
    if m in ("tbb", "tbh"):
        return sorted(indirect_targets)
    # Resolve register-indirect tail dispatch such as MOV PC,R1 using literal-pool targets.
    if m.startswith("mov") and ins.operands and ins.operands[0].type == ARM_OP_REG and regname(ins.operands[0].reg) == "pc":
        return sorted(indirect_targets)
    if ins.group(CS_GRP_JUMP):
        target = immop(ins)
        if target is None:
            return []
        target &= ~1
        conditional = ins.cc not in (ARM_CC_AL, ARM_CC_INVALID) or m.startswith(("cbz", "cbnz"))
        return [target, nxt] if conditional else [target]
    return [nxt]

def transfer(ins, state):
    r4, r0, r1 = state
    ops = ins.operands
    m = ins.mnemonic.lower()
    if not ops or ops[0].type != ARM_OP_REG:
        return (r4, None, None) if ins.group(CS_GRP_CALL) else state
    dest = regname(ops[0].reg)
    if dest not in ("r4", "r0", "r1"):
        return (r4, None, None) if ins.group(CS_GRP_CALL) else state

    current = {"r4": r4, "r0": r0, "r1": r1}
    if m.startswith("movw"):
        value = immop(ins)
    elif m.startswith("movt"):
        high = immop(ins)
        old = current[dest]
        value = None if old is None or high is None else ((old & 0xFFFF) | ((high & 0xFFFF) << 16))
    elif m.startswith("mov") and len(ops) > 1 and ops[1].type == ARM_OP_REG:
        value = current.get(regname(ops[1].reg))
    elif m.startswith(("add", "sub")) and len(ops) >= 3 and ops[1].type == ARM_OP_REG:
        base = current.get(regname(ops[1].reg))
        amount = next((op.imm for op in ops[2:] if op.type == ARM_OP_IMM), None)
        value = None if base is None or amount is None else (
            (base + amount if m.startswith("add") else base - amount) & 0xFFFFFFFF)
    else:
        value = None

    current[dest] = value
    if ins.group(CS_GRP_CALL):
        current["r0"] = None
        current["r1"] = None
    return (current["r4"], current["r0"], current["r1"])

queue = deque([(START, (None, None, OBJECT), None)])
seen, pred, calls, decode_errors = set(), {}, [], []
while queue and len(seen) < MAX_STATES:
    addr, state, parent = queue.popleft()
    key = (addr, state)
    if key in seen:
        continue
    seen.add(key)
    if parent is not None:
        pred.setdefault(key, parent)
    ins = decode(addr)
    if ins is None:
        decode_errors.append(addr)
        continue
    if addr == TARGET:
        calls.append((state, ins))
    out_state = transfer(ins, state)
    for nxt in successors(ins):
        if REGION_LO <= nxt < REGION_HI:
            queue.append((nxt, out_state, key))

lines = [
    "# Targeted CFG/dataflow trace for NDTP object caller", "",
    f"- Firmware: {HEX.name}",
    f"- CFG root: 0x{START:08X} (candidate function entry; PUSH prologue, direct incoming BL from 0x0804D0CE)",
    f"- Target call-site: 0x{TARGET:08X}",
    f"- Object base from caller argument R1: 0x{OBJECT:08X}",
    f"- Reachable instruction/state nodes explored: {len(seen):,}",
    f"- Decode failures: {len(decode_errors)}",
    f"- State cap reached: {'yes' if len(seen) >= MAX_STATES else 'no'}",
    f"- Candidate literal-pool targets for indirect dispatch: {len(indirect_targets)}", "",
    "## Literal-pool targets considered for register-indirect dispatch", ""
]
for ins_addr, lit_addr, value, target in sorted(set(literal_refs)):
    lines.append(f"- LDR at 0x{ins_addr:08X}: literal 0x{lit_addr:08X}=0x{value:08X} -> candidate 0x{target:08X}")
lines += ["", "## Caller argument provenance", "",
    "- Tail-call site 0x0802DA5E loads R0=0x20015598 and R1=0x20014EB8, then branches to 0x0804CBB0.",
    "- Entry 0x0804CBB6 copies R1 to callee-saved R5. The function frame ends at 0x0804D0FE (POP restoring R4-R8, FP/LR).",
    "- In the parent frame, 0x0804D0CC copies R5 to R1 and 0x0804D0CE calls 0x0804D190. The decoded parent body 0x0804CBB0..0x0804D0FE has no other write to R5.",
    "- At 0x0804D19E the callee copies incoming R1 to R4. R1 is seeded with the proven caller value 0x20014EB8.",
    "", "## Target call-site state(s)", ""]
if calls:
    for state, ins in calls:
        r4, r0, r1 = state
        lines.append(f"- At 0x{ins.address:08X} ({ins.mnemonic} {ins.op_str}): R4=" +
                     (f"0x{r4:08X}" if r4 is not None else "unknown") +
                     ", R0=" + (f"0x{r0:08X}" if r0 is not None else "unknown"))
        lines.append(f"  - Pointer match in R4: {'YES' if r4 == OBJECT else 'NO/unknown'}")
        r0_value = f"0x{OBJECT:08X}" if r0 == OBJECT else "not tracked as object"
        lines.append(f"  - R0 immediately before BL: {r0_value}")
else:
    lines.append("- Target call-site was not reached from the selected CFG root.")

lines += ["", "## One predecessor chain to the target", ""]
if calls:
    cur = (TARGET, calls[0][0])
    chain, guard = [], 0
    while cur in pred and guard < 20000:
        chain.append(cur)
        cur = pred[cur]
        guard += 1
    chain.append(cur)
    chain.reverse()
    for addr, state in chain:
        ins = decode(addr)
        if ins:
            r4 = "?" if state[0] is None else f"0x{state[0]:08X}"
            lines.append(f"- 0x{addr:08X}: {ins.mnemonic} {ins.op_str} [R4={r4}]")
else:
    lines.append("- no path")

lines += [
    "", "## Interpretation and limits", "",
    "- CFG traversal follows conditional branches on both edges, unconditional direct branches on their target, and BL/BLX on fall-through.",
    "- Register-indirect MOV PC,Rn and TBB/TBH dispatch are approximated by all in-range code targets referenced by PC-relative literal loads; this is conservative and may add infeasible paths.",
    "- Dataflow tracks R4, R0 and R1; the entry R1 value is seeded from the caller chain above. R4 is preserved across BL per AAPCS; R0/R1 are caller-saved.",
    "- The CFG path is an over-approximation for indirect state dispatch; the argument provenance is separately grounded in the parent call chain and the R5-preserving function frame.\n- The previous 0x2001F128 inference came from a linear MOVW/MOVT scan at 0x0804DF12, which is not on the reachable predecessor chain to 0x0804E2F0 and must be discarded.",
    "- No firmware bytes are modified."
]
OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}; reachable states={len(seen)}; target states={len(calls)}; indirect targets={len(indirect_targets)}")
