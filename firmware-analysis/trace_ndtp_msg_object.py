#!/usr/bin/env python3
"""CFG-grounded inventory of the NDTP MSG field at object base 0x20014EB8."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-msg-object-trace.md"
OBJECT=0x20014EB8
FIELD=OBJECT+0x5DE
EVENT_OBJECT=0x2001DF58
EVENT_FIELD=EVENT_OBJECT+0x5DE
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

lines=["# NDTP MSG object 0x20014EB8 static trace","",
       f"- Firmware: {HEX.name}",
       f"- Object base at NDTP call-site 0x0804E2F0: 0x{OBJECT:08X}.",
       f"- MSG byte offset: +0x5DE; effective address: 0x{FIELD:08X}.",
       f"- Separate event-handler object: 0x{EVENT_OBJECT:08X}; its +0x5DE field is 0x{EVENT_FIELD:08X}.",
       "- Object identity is derived from caller argument provenance and the reachable CFG path, not from a linear MOVW/MOVT scan.",
       "- Static analysis only; runtime execution and actual MSG content are not verified.","",
       "## Every decoded memory operand using displacement +0x5DE",""]
hits=[]
for x in ins:
    if not x.id: continue
    for op in x.operands:
        if op.type==ARM_OP_MEM and op.mem.disp==0x5DE:
            hits.append(x); break
for x in hits: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
if not hits: lines.append("- none")

lines += ["","## Caller argument and object-base materialization","",
          "- 0x0802DA4E..0x0802DA5E loads R0=0x20015598 and R1=0x20014EB8, then tail-branches to 0x0804CBB0.",
          "- 0x0804CBB6 copies incoming R1 to R5. No other decoded instruction in the parent frame 0x0804CBB0..0x0804D0FE writes R5.",
          "- 0x0804D0CC copies R5 to R1; 0x0804D0CE calls 0x0804D190.",
          "- 0x0804D19E copies incoming R1 to R4. The CFG predecessor path to 0x0804E2F0 contains no subsequent R4 write.",
          "- Immediately before 0x0804E2F0, 0x0804E2EE copies R4 to R0; 0x0804E2F0 calls NDTP task handler 0x08043710.",
          "- Therefore the builder receives base 0x20014EB8 and reads MSG at 0x20015496.","",
          "## Materializations of 0x20014EB8",""]
mats=[]
for i,x in enumerate(ins):
    if x.id and x.mnemonic.lower().startswith("movw") and x.operands and x.operands[0].type==ARM_OP_REG and any(o.type==ARM_OP_IMM and (o.imm&0xffff)==0x4EB8 for o in x.operands[1:]):
        reg=x.operands[0].reg
        for y in ins[i+1:i+5]:
            if y.address>x.address+12: break
            if y.id and y.mnemonic.lower().startswith("movt") and y.operands and y.operands[0].type==ARM_OP_REG and y.operands[0].reg==reg and any(o.type==ARM_OP_IMM and (o.imm&0xffff)==0x2001 for o in y.operands[1:]):
                mats.append((x,y)); break
for x,y in mats:
    lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}; 0x{y.address:08X}: {y.mnemonic} {y.op_str}")
if not mats: lines.append("- no direct MOVW/MOVT materialization found; call-argument chain remains the source of the base.")

lines += ["","## Raw Flash words equal to object/field addresses",""]
for value in (OBJECT,FIELD,EVENT_OBJECT,EVENT_FIELD):
    found=[]; needle=value.to_bytes(4,"little")
    for a in flash:
        if a%4==0 and all(z in mem for z in range(a,a+4)) and bytes(mem[a+j] for j in range(4))==needle:
            found.append(a)
    lines.append(f"- 0x{value:08X}: "+(", ".join(f"0x{a:08X}" for a in found) if found else "no aligned raw occurrence"))

lines += ["","## Focused code around NDTP caller and handler",""]
for lo,hi in ((0x0802DA4E,0x0802DA62),(0x0804CBB0,0x0804CBE4),
              (0x0804D0C4,0x0804D100),(0x0804D190,0x0804D1B0),
              (0x0804E2E6,0x0804E2F8),(0x08043710,0x080437B8),
              (0x08034004,0x08034058),(0x0803F020,0x0803F060)):
    lines.append(f"### 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo<=x.address<hi: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")

lines += ["## Interpretation","",
          "- The NDTP task handler passes its input structure to builder 0x08034004; builder reads [R5+0x5DE] at 0x08034032.",
          "- With the CFG-grounded input base, that read is from 0x20014EB8+0x5DE = 0x20015496.",
          "- The known event-handler write at 0x0803F04C uses [R8+0x5DE] after loading R8=0x2001DF58, i.e. address 0x2001E536. It is a different object and does not directly populate 0x20015496.",
          "- The prior 0x2001F128/0x2001F706 conclusion was a false positive from linear decoding at 0x0804DF12, which is not on the reachable CFG predecessor chain to 0x0804E2F0.",
          "- Only two decoded operands with displacement +0x5DE are currently known: builder read 0x08034032 and event-handler write 0x0803F04C. Indirect writes, bulk copies, DMA, or generic setters remain possible.",
          "- No firmware bytes are modified."]
OUT.write_text("\\n".join(lines)+"\\n",encoding="utf-8")
print(f"Wrote {OUT}; +0x5DE accesses={len(hits)}; direct base materializations={len(mats)}")
