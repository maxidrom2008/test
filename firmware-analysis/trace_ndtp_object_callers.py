#!/usr/bin/env python3
"""Find direct calls where a materialized 0x20014EB8 object pointer reaches R0-R3."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_CC_AL, ARM_CC_INVALID

ROOT = Path("firmware-analysis")
ih = IntelHex(str(ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"))
mem = {a: ih[a] for a in ih.addresses()}
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = True

flash = sorted(a for a in mem if 0x08000000 <= a < 0x09000000)
runs = []
if flash:
    start = prev = flash[0]
    for addr in flash[1:]:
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
ins_by_addr = {x.address: x for x in ins if x.id}
regids = {md.reg_name(i): i for i in range(1, 256) if md.reg_name(i)}


def imm(inst):
    return next((op.imm & 0xFFFFFFFF for op in inst.operands
                 if op.type == ARM_OP_IMM), None)


lines = [
    "# Calls receiving NDTP object pointer 0x20014EB8",
    "",
    "Static heuristic: tracks MOVW/MOVT and MOV register copies in all ARM registers, "
    "including callee-saved R4-R11, across direct calls (caller-saved registers are "
    "invalidated after BL). The local scan window is extended to 0x800 bytes / 512 "
    "decoded instructions to cover the known R4 materialization before 0x0804E2F0. "
    "This follows the fall-through path after conditional branches and stops at unconditional control-flow transfers; it is still not full CFG proof, and aliases "
    "through memory are not resolved.",
    "",
]
found = set()
tail_found = set()

for i, inst in enumerate(ins):
    if (not inst.id or inst.mnemonic.lower() != "movw" or
            len(inst.operands) < 2 or inst.operands[0].type != ARM_OP_REG or
            imm(inst) != 0x4EB8):
        continue

    dest_reg = inst.operands[0].reg
    match = None
    for j in range(i + 1, min(i + 5, len(ins))):
        candidate = ins[j]
        if candidate.address > inst.address + 12:
            break
        if (candidate.id and candidate.mnemonic.lower() == "movt" and
                candidate.operands and candidate.operands[0].type == ARM_OP_REG and
                candidate.operands[0].reg == dest_reg and imm(candidate) == 0x2001):
            match = j
            break
    if match is None:
        continue

    regs = {dest_reg: 0x20014EB8}
    for y in ins[match + 1:min(match + 513, len(ins))]:
        if y.address - ins[match].address > 0x800 or not y.id:
            break

        ops = y.operands
        mnemonic = y.mnemonic.lower()
        if ops and ops[0].type == ARM_OP_REG:
            dest = ops[0].reg
            value = None
            if len(ops) > 1 and ops[1].type == ARM_OP_REG:
                value = regs.get(ops[1].reg)

            if mnemonic == "mov" and value is not None:
                regs[dest] = value
            elif mnemonic.startswith(("add", "sub")) and len(ops) > 2 and ops[1].type == ARM_OP_REG:
                base = regs.get(ops[1].reg)
                amount = next((op.imm for op in ops[2:] if op.type == ARM_OP_IMM), None)
                if base is not None and amount is not None:
                    regs[dest] = (base + amount if mnemonic.startswith("add") else base - amount) & 0xFFFFFFFF
                else:
                    regs.pop(dest, None)
            elif mnemonic.startswith(("ldr", "mov", "movw", "movt", "eor", "orr", "and", "lsl", "lsr", "mul")):
                regs.pop(dest, None)

        if y.group(CS_GRP_CALL):
            args = [regs.get(regids.get(f"r{k}", -1)) for k in range(4)]
            if 0x20014EB8 in args:
                target = imm(y)
                key = (y.address, target, tuple(args))
                if key not in found:
                    found.add(key)
                    lines.append(
                        f"## Call 0x{y.address:08X} -> " +
                        (f"0x{target & ~1:08X}" if target is not None else "indirect")
                    )
                    lines.append(
                        f"- Object materialized at 0x{inst.address:08X}; "
                        "call args R0-R3 = " +
                        ", ".join("—" if value is None else f"0x{value:08X}" for value in args)
                    )
                    lines.append(f"- Pointer-bearing registers at call: " +
                                 ", ".join(f"{md.reg_name(reg)}=0x{value:08X}"
                                           for reg, value in sorted(regs.items())
                                           if value == 0x20014EB8))
                    for z in ins[max(0, match - 2):ins.index(y) + 1]:
                        if inst.address <= z.address <= y.address:
                            lines.append(f"- 0x{z.address:08X}: {z.mnemonic} {z.op_str}")
                    lines.append("")

            # AAPCS caller-saved registers are not assumed to survive BL.
            for name in ("r0", "r1", "r2", "r3", "r12", "lr"):
                reg_id = regids.get(name)
                if reg_id is not None:
                    regs.pop(reg_id, None)
        # Follow only the fall-through edge of conditional branches. Never
        # carry register state across an unconditional jump/return or an
        # indirect tail dispatch into a different basic block.
        if y.group(CS_GRP_JUMP):
            m = y.mnemonic.lower()
            conditional = (m.startswith(("cbz", "cbnz")) or
                           y.cc not in (ARM_CC_AL, ARM_CC_INVALID))
            if not conditional:
                # Treat an unconditional direct branch as a tail-call only
                # when its target begins with a recognizable PUSH/STMDB prologue.
                args = [regs.get(regids.get(f"r{k}", -1)) for k in range(4)]
                target = imm(y)
                target_ins = ins_by_addr.get(target & ~1) if target is not None else None
                has_prologue = (target_ins is not None and
                                target_ins.mnemonic.lower().startswith(("push", "stmdb")))
                if 0x20014EB8 in args and has_prologue:
                    key = (y.address, target, tuple(args))
                    if key not in tail_found:
                        tail_found.add(key)
                        lines.append(f"## Tail-call candidate 0x{y.address:08X} -> 0x{target & ~1:08X}")
                        lines.append("- Target has a decoded PUSH/STMDB prologue; args R0-R3 = " +
                                     ", ".join("—" if value is None else f"0x{value:08X}" for value in args))
                        for z in ins[max(0, match - 2):ins.index(y) + 1]:
                            if inst.address <= z.address <= y.address:
                                lines.append(f"- 0x{z.address:08X}: {z.mnemonic} {z.op_str}")
                        lines.append("")
                break

lines += [
    "## Summary",
    "",
    f"- Direct calls identified with the object pointer in R0-R3: {len(found)}.",
    f"- Candidate unconditional tail branches with the object pointer in R0-R3: {len(tail_found)}.",
    "- Callee-saved R4-R11 are retained across BL per AAPCS; caller-saved registers are cleared.",
    "- This is still a linear candidate scan, not a control-flow proof; inspect call-site CFG before treating a candidate as reachable.",
    "- Stored pointers, indirect calls, and bulk-copy descriptors require separate tracing.",
    "- No firmware bytes are modified.",
]
(ROOT / "ndtp-object-callers.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote ndtp-object-callers.md: {len(found)} direct calls; {len(tail_found)} tail branches")
