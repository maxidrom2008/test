#!/usr/bin/env python3
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm import ARM_OP_MEM
ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"callback-field-writers.md"
ih=IntelHex(str(HEX)); mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
ranges=[]
addrs=sorted(a for a in mem if 0x08000000<=a<0x09000000)
if addrs:
 s=p=addrs[0]
 for a in addrs[1:]:
  if a!=p+1:
   if p-s>=8:ranges.append((s,p+1))
   s=a
  p=a
 if p-s>=8:ranges.append((s,p+1))
ins=[]
for s,e in ranges: ins.extend(md.disasm(bytes(mem[a] for a in range(s,e)),s))
ins.sort(key=lambda x:x.address)
lines=["# Callback field +0x5C writer trace","",f"Input: {HEX.name}; {len(ins)} instructions decoded.","",
"## Candidate object-field writes","",
"These are instruction-level candidates only. Register provenance and object identity are checked in the focused windows."]
for x in ins:
 if x.id==0: continue
 for op in x.operands:
  if op.type==ARM_OP_MEM and op.mem.disp==0x5c and op.mem.base!=0:
   if x.mnemonic.lower().startswith(("str","stm","st")):
    lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += ["","## Context windows",""]
windows=[
 (0x0800CF20,0x0800CF70,"0x0800CF50 STRD candidate"),
 (0x08020390,0x08020410,"0x080203C4/0x080203C8 STR candidates"),
 (0x08037480,0x08037510,"0x080374C0 STR candidate"),
 (0x0804F900,0x0804F9B0,"0x0804F94C STRD and follow-up"),
 (0x08057720,0x08057780,"0x0805774C STRD candidate"),
 (0x080531A0,0x08053210,"indirect callback dispatch at 0x080531DE"),
]
for lo,hi,label in windows:
 lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
 for x in ins:
  if lo<=x.address<hi: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
 lines.append("")
lines += ["## Descriptor table pointer cross-check","",
"Descriptor records at 0x0805C624 have 0x1C-byte stride. The first word is 0x08053225 (Thumb callback) in all ten records. The instruction scan checks for literal address construction and direct references; absence of a direct xref does not establish that the table is unused."]
for x in ins:
 if x.id==0:continue
 if "0x805c624" in x.op_str.lower() or "0x0805c624" in x.op_str.lower():
  lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += ["","## Current conclusion","",
"- 0x080531DE calls the pointer stored at [r4+0x5C].",
"- The scan found several unrelated +0x5C stores; the exact writer for the object in the dispatch routine is not yet proven.",
"- Do not equate any candidate writer with the callback field without matching its base-object provenance and constructor path.",
"- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}.")
