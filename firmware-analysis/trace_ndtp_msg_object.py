#!/usr/bin/env python3
"""Focused static inventory of the NDTP MSG object at 0x2001F128."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_JUMP, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-msg-object-trace.md"
ih=IntelHex(str(HEX)); mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
flash=sorted(a for a in mem if 0x08000000<=a<0x09000000)
runs=[]
if flash:
    s=p=flash[0]
    for a in flash[1:]:
        if a!=p+1:
            if p-s>=8:runs.append((s,p+1))
            s=a
        p=a
    if p-s>=8:runs.append((s,p+1))
ins=[]
for s,e in runs: ins.extend(md.disasm(bytes(mem[a] for a in range(s,e)),s))
ins.sort(key=lambda x:x.address)
def rd32(a):
    if all(z in mem for z in range(a,a+4)):
        return sum(mem[a+i]<<(8*i) for i in range(4))
    return None

lines=["# NDTP MSG object 0x2001F128 static trace","",
       f"- Firmware: {HEX.name}",
       f"- Decoded Thumb instructions: {len(ins):,}",
       "- Object base inferred at NDTP call-site 0x0804E2F0: 0x2001F128.",
       "- MSG byte offset: +0x5DE; effective address: 0x2001F706.",
       "- This is static analysis; it does not prove runtime execution.","",
       "## Every decoded memory operand using displacement +0x5DE",""]
hits=[]
for x in ins:
    if not x.id: continue
    for op in x.operands:
        if op.type==ARM_OP_MEM and op.mem.disp==0x5DE:
            hits.append(x); break
for x in hits: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
if not hits: lines.append("- none")
lines += ["","## Materializations of object base 0x2001F128",""]
mats=[]
for i,x in enumerate(ins):
    if x.id and x.mnemonic.lower().startswith("movw") and x.operands and x.operands[0].type==ARM_OP_REG and any(o.type==ARM_OP_IMM and (o.imm&0xffff)==0xF128 for o in x.operands[1:]):
        seq=[x]
        reg=x.operands[0].reg
        for y in ins[i+1:i+5]:
            if y.address>x.address+12: break
            if y.id and y.mnemonic.lower().startswith("movt") and y.operands and y.operands[0].type==ARM_OP_REG and y.operands[0].reg==reg and any(o.type==ARM_OP_IMM and (o.imm&0xffff)==0x2001 for o in y.operands[1:]):
                seq.append(y); mats.append((x.address,reg,seq)); break
for addr,reg,seq in mats:
    lines.append(f"### 0x{addr:08X} -> R{md.reg_name(reg)[1:]} = 0x2001F128")
    for x in seq: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    for y in ins:
        if addr<y.address<=addr+0x40:
            lines.append(f"- 0x{y.address:08X}: {y.mnemonic} {y.op_str}")
    lines.append("")
if not mats: lines.append("- no MOVW/MOVT pair found")
lines += ["## Raw Flash words equal to object base or MSG field address",""]
for value in (0x2001F128,0x2001F706,0x2001DF58,0x2001E536):
    found=[]
    needle=value.to_bytes(4,"little")
    for a in flash:
        if a%4==0 and all(z in mem for z in range(a,a+4)) and bytes(mem[a+j] for j in range(4))==needle:
            found.append(a)
    lines.append(f"- 0x{value:08X}: "+(", ".join(f"0x{a:08X}" for a in found) if found else "no aligned raw occurrence"))
lines += ["","## Literal-pool references to the object/field",""]
for x in ins:
    if not x.id or not x.mnemonic.lower().startswith("ldr") or len(x.operands)<2 or x.operands[1].type!=ARM_OP_MEM: continue
    mo=x.operands[1].mem
    if md.reg_name(mo.base) not in ("pc","r15"): continue
    lit=((x.address+4)&~3)+mo.disp; v=rd32(lit)
    if v in (0x2001F128,0x2001F706,0x2001DF58,0x2001E536):
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}; literal @0x{lit:08X}=0x{v:08X}")
if len(lines)==0: lines.append("- none")
lines += ["","## Focused code around NDTP caller and handler",""]
for lo,hi in ((0x0804DF00,0x0804DF50),(0x0804E280,0x0804E320),(0x08043710,0x080437C0),(0x08034004,0x08034058),(0x0803F020,0x0803F060)):
    lines.append(f"### 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo<=x.address<hi: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")
lines += ["## Interpretation","",
          "- The known builder read uses [R5+0x5DE]; the task handler passes its input structure to the builder.",
          "- The event-handler write uses [R8+0x5DE] after loading R8=0x2001DF58.",
          "- The call-site audit identifies the NDTP task structure base as 0x2001F128, making its MSG byte 0x2001F706.",
          "- These bases differ. A writer to 0x2001DF58+0x5DE cannot directly populate 0x2001F128+0x5DE absent a copy/alias mechanism.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; +0x5DE accesses={len(hits)}; object base materializations={len(mats)}")
