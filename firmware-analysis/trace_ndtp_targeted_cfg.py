#!/usr/bin/env python3
"""Targeted CFG/dataflow check for the NDTP object pointer at 0x0804E2F0."""
from collections import deque, defaultdict
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_CC_AL, ARM_CC_INVALID

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "ndtp-targeted-cfg.md"
START = 0x0804D190
TARGET = 0x0804E2F0
OBJECT = 0x2001F128
MAX_STATES = 200000

ih = IntelHex(str(HEX))
mem = {a: ih[a] for a in ih.addresses()}
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = False
regnames = {i: md.reg_name(i) for i in range(1, 256) if md.reg_name(i)}
rid = {name: i for i, name in regnames.items()}

def decode(addr):
    if not all(a in mem for a in range(addr, addr + 4)):
        return None
    raw = bytes(mem[a] for a in range(addr, addr + 4))
    return next(md.disasm(raw, addr, count=1), None)

def immop(ins):
    return next((op.imm & 0xFFFFFFFF for op in ins.operands if op.type == ARM_OP_IMM), None)

def regname(reg):
    return md.reg_name(reg).lower()

def successors(ins):
    nxt = ins.address + ins.size
    m = ins.mnemonic.lower()
    if m in ("bx", "pop", "pop.w") and ("pc" in ins.op_str.lower() or m == "bx"):
        if m == "bx" and ins.operands and ins.operands[0].type == ARM_OP_REG and regname(ins.operands[0].reg) == "lr":
            return []
        if "pc" in ins.op_str.lower():
            return []
    if m in ("tbb", "tbh"):
        return []
    if ins.group(CS_GRP_JUMP):
        target = immop(ins)
        if target is None:
            return []
        target &= ~1
        conditional = ins.cc not in (ARM_CC_AL, ARM_CC_INVALID) or m.startswith(("cbz", "cbnz"))
        return [target, nxt] if conditional else [target]
    return [nxt]

def transfer(ins, state):
    r4, r0 = state
    ops = ins.operands
    m = ins.mnemonic.lower()
    if not ops or ops[0].type != ARM_OP_REG:
        if ins.group(CS_GRP_CALL):
            return (r4, None)
        return state
    dest = regname(ops[0].reg)
    if dest not in ("r4", "r0"):
        if ins.group(CS_GRP_CALL):
            return (r4, None)
        return state

    value = None
    if m.startswith("movw"):
        value = immop(ins)
        if dest == "r4":
            r4 = value
        else:
            r0 = value
    elif m.startswith("movt"):
        high = immop(ins)
        old = r4 if dest == "r4" else r0
        value = None if old is None or high is None else ((old & 0xFFFF) | ((high & 0xFFFF) << 16))
        if dest == "r4":
            r4 = value
        else:
            r0 = value
    elif m.startswith("mov") and len(ops) > 1 and ops[1].type == ARM_OP_REG:
        src = regname(ops[1].reg)
        value = r4 if src == "r4" else r0 if src == "r0" else None
        if dest == "r4":
            r4 = value
        else:
            r0 = value
    elif m.startswith(("add", "sub")) and len(ops) >= 3 and ops[1].type == ARM_OP_REG:
        src = regname(ops[1].reg)
        base = r4 if src == "r4" else r0 if src == "r0" else None
        amount = next((op.imm for op in ops[2:] if op.type == ARM_OP_IMM), None)
        if base is not None and amount is not None:
            value = (base + amount if m.startswith("add") else base - amount) & 0xFFFFFFFF
        if dest == "r4":
            r4 = value
        else:
            r0 = value
    else:
        if dest == "r4":
            r4 = None
        else:
            r0 = None
    if ins.group(CS_GRP_CALL):
        r0 = None
    return (r4, r0)

# Worklist over reachable instruction addresses, retaining distinct abstract states.
queue = deque([(START, (None, None), None)])
seen = set()
pred = {}
calls = []
decode_errors = []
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
        if START <= nxt < 0x0804E700:
            queue.append((nxt, out_state, key))

lines = [
    "# Targeted CFG/dataflow trace for NDTP object caller",
    "",
    f"- Firmware: {HEX.name}",
    f"- CFG root: 0x{START:08X} (candidate function entry; PUSH prologue, direct incoming branch from 0x0804D0CE)",
    f"- Target call-site: 0x{TARGET:08X}",
    f"- Object base expected: 0x{OBJECT:08X}",
    f"- Reachable instruction/state nodes explored: {len(seen):,}",
    f"- Decode failures: {len(decode_errors)}",
    f"- State cap reached: {'yes' if len(seen) >= MAX_STATES else 'no'}",
    "",
    "## Target call-site state(s)",
    "",
]
if calls:
    for state, ins in calls:
        r4, r0 = state
        lines.append(f"- At 0x{ins.address:08X} ({ins.mnemonic} {ins.op_str}): R4=" +
                     (f"0x{r4:08X}" if r4 is not None else "unknown") +
                     ", R0=" + (f"0x{r0:08X}" if r0 is not None else "unknown"))
        lines.append(f"  - Pointer match in R4: {'YES' if r4 == OBJECT else 'NO/unknown'}")
        lines.append(f"  - R0 immediately before BL: {'0x2001F128' if r0 == OBJECT else 'not tracked as object'}")
else:
    lines.append("- Target call-site was not reached from the selected CFG root.")

lines += ["", "## One predecessor chain to the target", ""]
if calls:
    # Reconstruct the first reachable target state from predecessor links.
    target_key = (TARGET, calls[0][0])
    chain = []
    cur = target_key
    guard = 0
    while cur in pred and guard < 10000:
        chain.append(cur)
        cur = pred[cur]
        guard += 1
    chain.append(cur)
    chain.reverse()
    for addr, state in chain:
        ins = decode(addr)
        if ins:
            r4 = "?" if state[0] is None else f"0x{state[0]:08X}"
            lines.append(f"- 0x{addr:08X}: {ins.mnemonic} {ins.op_str}  [R4={r4}]")
else:
    lines.append("- no path")

lines += [
    "",
    "## Interpretation and limits",
    "",
    "- This is a reachable-instruction CFG traversal from the candidate function entry, following both edges of conditional branches, only the target edge of unconditional branches, and the fall-through edge of calls.",
    "- The abstract dataflow tracks R4 and R0; R4 is preserved across BL per AAPCS, while R0 is treated as caller-saved.",
    "- Indirect branches (including TBB/TBH) terminate that path; unresolved indirect control flow can make the traversal incomplete.",
    "- This targeted check is stronger than the previous linear scan but remains static and depends on the correctness of the chosen function root.",
    "- No firmware bytes are modified.",
]
OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}; reachable states={len(seen)}; target states={len(calls)}")
