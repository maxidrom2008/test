#!/usr/bin/env python3
"""Focused provenance report for the candidate NDTP callback store at 0x0804E7E4."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "ndtp-callback-registration.md"
TARGET = 0x0804E7E4
FUNC = 0x0804E668
OBJECT = 0x20014EB8
FIELD = OBJECT + 0x5C0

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
    f"- Candidate store: 0x{TARGET:08X}",
    f"- Candidate function region/entry to inspect: 0x{FUNC:08X}",
    f"- NDTP object candidate: 0x{OBJECT:08X}; callback field candidate: 0x{FIELD:08X}",
    "- Static report only; no runtime execution and no HEX modification.",
    "",
    "## Direct call/jump references to 0x0804E668",
    ""
]
refs = []
for x in ins:
    if not x.id:
        continue
    for op in x.operands:
        if op.type == ARM_OP_IMM and (op.imm & ~1) == FUNC:
            refs.append(x)
            break
if refs:
    for x in refs:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
else:
    lines.append("- no direct immediate references found")

lines += ["", "## Disassembly around function and candidate store", ""]
for x in ins:
    if FUNC - 0x30 <= x.address <= TARGET + 0x20 and x.id:
        marker = "  <== candidate store" if x.address == TARGET else ""
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}{marker}")

lines += ["", "## Literal pool words near candidate function", ""]
for a in range(0x0804E7F0, 0x0804E830, 4):
    v = word(a)
    if v is not None:
        lines.append(f"- 0x{a:08X}: 0x{v:08X}" +
                     (f" (Thumb target 0x{v & ~1:08X})" if 0x08000000 <= (v & ~1) < 0x09000000 else ""))

lines += ["", "## All decoded stores using displacement +0x5C0", ""]
hits = []
for x in ins:
    if not x.id:
        continue
    for op in x.operands:
        if op.type == ARM_OP_MEM and op.mem.disp == 0x5C0:
            hits.append(x)
            break
if hits:
    for x in hits:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
else:
    lines.append("- none")

lines += [
    "",
    "## Interpretation",
    "",
    "- At 0x0804E7E0 the code loads R0 from [R5+8]; at 0x0804E7E4 it stores R0 to [R4+0x5C0].",
    "- This is a plausible callback-registration operation, but the object identity of R4 and the provenance/content of R5 are not established by this report.",
    "- The separate store at 0x0804B168 clears [R4+0x5C0]; it is not a registration writer.",
    "- Next proof required: recover the function entry/callers and R4/R5 dataflow into 0x0804E7E4; then decode the table record addressed by R5.",
    "- No firmware bytes are modified."
]
OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}; direct refs={len(refs)}; +0x5C0 sites={len(hits)}")
