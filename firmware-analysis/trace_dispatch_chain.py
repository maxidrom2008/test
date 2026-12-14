#!/usr/bin/env python3
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM
ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"dispatch-chain-trace.md"
ih=IntelHex(str(HEX)); mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
addrs=sorted(a for a in mem if 0x08000000<=a<0x09000000)
runs=[]
if addrs:
 s=p=addrs[0]
 for a in addrs[1:]:
  if a!=p+1:
   if p-s>=8:runs.append((s,p+1))
   s=a
  p=a
 if p-s>=8:runs.append((s,p+1))
ins=[]
for s,e in runs: ins.extend(md.disasm(bytes(mem[a] for a in range(s,e)),s))
ins.sort(key=lambda x:x.address)
targets={0x08053224:"selector-to-event-state thunk",0x08032FD0:"thunk tail target",0x0803ED00:"large event/state routine window",0x0803EE70:"event routine internal state handler",0x0803F018:"message-code range gate",0x08034004:"NDTP builder",0x08043710:"NDTP task"}
lines=["# Dispatch-chain static trace","",f"Input: {HEX.name}; {len(ins)} decoded instructions; {len(runs)} contiguous Flash ranges.","","## Direct control-flow references to candidate addresses",""]
refs=[]
for x in ins:
 if x.id==0: continue
 if x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP):
  for o in x.operands:
   if o.type==ARM_OP_IMM:
    d=o.imm&~1
    if d in targets or 0x0803ED00<=d<=0x0803F220:
     refs.append((x.address,d,x.mnemonic,x.op_str))
for a,d,m,o in refs: lines.append(f"- 0x{a:08X} -> 0x{d:08X} ({targets.get(d,'inside event routine')}): {m} {o}")
if not refs:lines.append("- none")
lines += ["","## Raw Flash pointer words (aligned and unaligned)",""]
ptrs={0x08053225,0x08032FD1,0x0803ED01,0x0803EE71,0x08034005,0x08043711}
for p in sorted(ptrs):
 hits=[]
 for a in addrs:
  if a+3 in mem and sum(mem[a+j]<<(8*j) for j in range(4))==p:hits.append(a)
 lines.append(f"### Thumb pointer 0x{p:08X}: "+(", ".join(f"0x{x:08X}" for x in hits) if hits else "no raw occurrence"))
 for a in hits:
  lines.append(f"  bytes around 0x{a:08X}: "+" ".join(f"{mem.get(z,0):02X}" for z in range(max(a-16,addrs[0]),a+20))
)
lines += ["","## Disassembly windows",""]
for lo,hi,label in [(0x08032F90,0x08033040,"tail target 0x08032FD0"),(0x08053180,0x08053248,"preceding function and selector thunk"),(0x08053224,0x08053244,"selector thunk"),(0x0803EC00,0x0803EE70,"event routine prologue and first half"),(0x0803EE70,0x0803F0D8,"event routine message-code branch"),(0x0803F0D0,0x0803F220,"event routine continuation"),(0x08043780,0x08043810,"NDTP task caller")]:
 lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
 for x in ins:
  if lo<=x.address<hi:lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
 lines.append("")
lines += ["## Static conclusions","",
"- A direct BL/B reference proves only a static edge; conditional execution is not established.",
"- A raw pointer match identifies a possible callback/table entry but not its owning dispatch table.",
"- The candidate thunk at 0x08053224 reads 0x20002C51, writes 0x20014960, then tail-branches to 0x08032FD0. Its caller/registration still has to be identified.",
"- The event handler's message code is copied to object +0x5DE only on the <=28 path at 0x0803F018..0x0803F04C.",
"- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; {len(refs)} direct refs to target region.")
