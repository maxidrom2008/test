#!/usr/bin/env python3
"""Trace all statically recoverable accesses to the message-code global.

This is a conservative Thumb constant-propagation pass. It deliberately reports
only memory operands whose base register is proven to equal 0x20014960 at that
instruction. It does not claim that a conditional path executes at runtime.
"""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_OP_MEM

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "message-code-global-xrefs.md"
TARGET = 0x20014960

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

instructions = []
for start, end in runs:
    instructions.extend(md.disasm(bytes(mem[a] for a in range(start, end)), start))
instructions.sort(key=lambda x: x.address)

def reg_write(ins, regs):
    """Update or invalidate the tracked constant for the destination register."""
    ops = ins.operands
    if not ops or ops[0].type != ARM_OP_REG:
        return
    dst = ops[0].reg
    mnemonic = ins.mnemonic.lower()
    if len(ops) >= 2 and ops[1].type == ARM_OP_IMM:
        imm = ops[1].imm & 0xFFFFFFFF
        if mnemonic == "movw":
            regs[dst] = imm & 0xFFFF
            return
        if mnemonic == "movt" and dst in regs:
            regs[dst] = ((imm & 0xFFFF) << 16) | (regs[dst] & 0xFFFF)
            return
        if mnemonic in ("mov", "movs"):
            regs[dst] = imm
            return
    if len(ops) >= 2 and ops[1].type == ARM_OP_REG:
        src = ops[1].reg
        if mnemonic in ("mov", "movs") and src in regs:
            regs[dst] = regs[src]
            return
        if mnemonic in ("add", "adds", "sub", "subs") and src in regs and len(ops) >= 3 and ops[2].type == ARM_OP_IMM:
            delta = ops[2].imm
            regs[dst] = (regs[src] + (delta if mnemonic.startswith("add") else -delta)) & 0xFFFFFFFF
            return
    # Any other destination write invalidates our simple proof.
    regs.pop(dst, None)

events = []
regs = {}
previous_end = None
for ins in instructions:
    if ins.id == 0:
        regs.clear()
        previous_end = None
        continue
    if previous_end is not None and ins.address != previous_end:
        regs.clear()
    previous_end = ins.address + ins.size

    mnemonic = ins.mnemonic.lower()
    for op in ins.operands:
        if op.type == ARM_OP_MEM and op.mem.base in regs:
            effective = (regs[op.mem.base] + op.mem.disp) & 0xFFFFFFFF
            if effective == TARGET:
                if mnemonic.startswith("str"):
                    kind = "WRITE"
                elif mnemonic.startswith("ldr"):
                    kind = "READ"
                else:
                    kind = "ACCESS"
                events.append((ins.address, kind, ins.mnemonic, ins.op_str, regs[op.mem.base], op.mem.disp))
    reg_write(ins, regs)

lines = [
    "# XREF всех доказуемых обращений к 0x20014960",
    "",
    f"- Firmware: `{HEX.name}`",
    f"- Decoded Thumb instructions: {len(instructions):,} in {len(runs)} contiguous Flash ranges.",
    f"- Target global: `0x{TARGET:08X}`.",
    "- Метод: консервативное линейное отслеживание констант MOVW/MOVT, MOV и ADD/SUB immediate.",
    "- Это статические кандидаты; условие выполнения ветки и фактический порядок записей во время события не устанавливаются.",
    "",
    "## Найденные обращения",
    "",
]
if events:
    lines += ["| Адрес инструкции | Тип | Инструкция | Доказанная база | Смещение |", "|---:|---|---|---:|---:|"]
    for address, kind, mnemonic, operands, base, disp in events:
        lines.append(f"| `0x{address:08X}` | {kind} | `{mnemonic} {operands}` | `0x{base:08X}` | `{disp:+#x}` |")
else:
    lines.append("Не найдено обращений с доказуемой константной базой. Это не доказывает отсутствия обращений: адрес может поступать через literal pool, таблицу, аргумент функции или вычисляться неотслеживаемой инструкцией.")

writes = [e for e in events if e[1] == "WRITE"]
reads = [e for e in events if e[1] == "READ"]
lines += [
    "",
    "## Сводка",
    "",
    f"- Записей, найденных этим проходом: **{len(writes)}**.",
    f"- Чтений, найденных этим проходом: **{len(reads)}**.",
    f"- Прочих обращений: **{len(events) - len(writes) - len(reads)}**.",
    "",
    "## Ограничения и следующий шаг",
    "",
    "- Сброс отслеживания на разрывах HEX и неизвестных операциях предотвращает перенос ложной provenance через произвольный код.",
    "- Линейный проход не является CFG/data-flow-анализом: при слиянии ветвей он может пропустить обращения либо оставить только локально доказуемые.",
    "- Для доказательства последней записи перед NDTP builder нужно сопоставить найденные записи с CFG вызываемых функций и снять runtime trace/RAM snapshot непосредственно перед чтением `[object+0x5DE]`.",
    "- Скрипт не изменяет HEX.",
]
OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}: {len(events)} accesses, {len(writes)} writes, {len(reads)} reads.")
