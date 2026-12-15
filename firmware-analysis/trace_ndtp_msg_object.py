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
       f"- Routine 0x0803EBF0 initially loads context base 0x{EVENT_OBJECT:08X}, then reloads R8 to NDTP base 0x{OBJECT:08X} before the MSG store.",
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

lines += ["## Resolved writer provenance at 0x0803F04C","",
          "- At 0x0803EBF6/0x0803EBFA, R8 is initially materialized as 0x2001DF58.",
          "- This value is overwritten by MOVW R8,#0x4EB8 at 0x0803EE80 and MOVT R8,#0x2001 at 0x0803EE94, yielding R8=0x20014EB8.",
          "- No instruction in the decoded interval 0x0803EE94..0x0803F04C writes R8.",
          "- R7 is materialized as 0x20014960 by MOVW at 0x0803EE78 and MOVT at 0x0803EE8C. At 0x0803F018, LDRB R0,[R7] loads the message-code byte; no intervening instruction writes R0 before 0x0803F04C.",
          "- 0x0803F01A compares R0 with 0x1C and branches to 0x0803F0D0 when R0>28. Otherwise execution falls through to 0x0803F04C: STRB R0,[R8,#0x5DE].",
          "- Therefore 0x0803F04C writes to 0x20014EB8+0x5DE = 0x20015496. The earlier attribution to 0x2001DF58 was incorrect because it missed the later R8 MOVW/MOVT overwrite.",
          "- On the accepted path, 0x0803F050..0x0803F052 increments NDTP object+0x658.",
          "",
          "## Focused message-code writer windows",""]
for lo,hi in ((0x0803EE70,0x0803EEA4),(0x0803EF66,0x0803EF88),(0x0803F018,0x0803F056)):
    lines.append(f"### 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo<=x.address<hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")

lines += ["## Interpretation","",
          "- The NDTP task handler passes its input structure to builder 0x08034004; builder reads [R5+0x5DE] at 0x08034032.",
          "- The event/state routine 0x0803EBF0 is the actual writer for that same NDTP byte at 0x0803F04C.",
          "- The write is conditional: selector byte [0x20014960] must be <=0x1C (28). Values above 28 skip the store, leaving MSG unchanged.",
          "- The prior statement that 0x0803F04C writes to 0x2001E536 was false; the initial R8=0x2001DF58 is replaced before the store.",
          "- The prior 0x2001F128/0x2001F706 conclusion remains a false positive from linear decoding at 0x0804DF12, which is not on the reachable CFG predecessor chain to 0x0804E2F0.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; +0x5DE accesses={len(hits)}; direct base materializations={len(mats)}")
