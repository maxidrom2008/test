#!/usr/bin/env python3
"""Trace the separate two-slot scheduler at 0x200001FC and its callback registrations."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_OP_MEM, ARM_REG_PC

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"two-slot-dispatch-trace.md"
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
for s,e in runs:ins.extend(md.disasm(bytes(mem[a] for a in range(s,e)),s))
ins.sort(key=lambda x:x.address)

BASE=0x200001FC; STRIDE=0x28
SLOTS={0:{"+0x00":0x200001FC,"+0x04":0x20000200,"+0x14":0x20000210,"+0x18":0x20000214,"+0x1C":0x20000218,"+0x24":0x20000220},
       1:{"+0x00":0x20000224,"+0x04":0x20000228,"+0x14":0x20000238,"+0x18":0x2000023C,"+0x1C":0x20000240,"+0x24":0x20000248}}
CANDIDATES={0x0802C877:"pending-state callback (Thumb)",0x0802C7D5:"sentinel-30 callback (Thumb)",0x0802C8CD:"EFD1 task callback (Thumb)",0x08054237:"state-3 helper (Thumb)"}

def word(a):
 if all(a+i in mem for i in range(4)):return sum(mem[a+i]<<(8*i) for i in range(4))
 return None

lines=["# Two-slot scheduler and callback registration trace","",
 f"- Firmware: {HEX.name}",f"- Thumb instructions decoded: {len(ins):,}; Flash ranges: {len(runs)}.",
 "- Scheduler table: base 0x200001FC, record stride 0x28; indices 0 and 1 are explicitly dispatched from 0x0805424E.",
 "- Static analysis only; indirect/runtime registrations are not inferred without a writer or table consumer.","",
 "## Candidate callback pointers in Flash",""]
for p,name in CANDIDATES.items():
 hits=[a for a in addrs if word(a)==p]
 lines.append(f"- {name} 0x{p:08X}: "+(", ".join(f"0x{x:08X}" for x in hits) if hits else "no raw little-endian word"))

lines += ["","## Pointer-like words in 0x08062800..0x08062B00",""]
ptrhits=[]
for a in range(0x08062800,0x08062B00-3):
 v=word(a)
 if v is not None and 0x08000000<=v<0x08100000 and (v&1):ptrhits.append((a,v))
for a,v in ptrhits:lines.append(f"- 0x{a:08X} -> 0x{v:08X}")
if not ptrhits:lines.append("- none")

lines += ["","## Code references to the 0x08062800..0x08062B00 region",""]
regionrefs=[]
for x in ins:
 if not x.id:continue
 for o in x.operands:
  if o.type==ARM_OP_MEM and o.mem.base==ARM_REG_PC:
   ea=((x.address+4)&~3)+o.mem.disp
   if 0x08062800<=ea<0x08062B00:regionrefs.append((x.address,ea,x.mnemonic,x.op_str,"literal"))
  elif o.type==ARM_OP_IMM and x.mnemonic.lower().startswith("adr"):
   ea=o.imm&0xffffffff
   if 0x08062800<=ea<0x08062B00:regionrefs.append((x.address,ea,x.mnemonic,x.op_str,"adr"))
for a,ea,m,o,k in regionrefs:lines.append(f"- 0x{a:08X} {k} -> 0x{ea:08X}: {m} {o}")
if not regionrefs:lines.append("- no PC-relative literal/ADR reference decoded")

lines += ["","## Constant-proven reads/writes of scheduler record fields",""]
targets={v:(slot,field) for slot,fields in SLOTS.items() for field,v in fields.items()}
regs={};prev=None;events=[]
for x in ins:
 if not x.id:regs.clear();prev=None;continue
 if prev is not None and x.address!=prev:regs.clear()
 prev=x.address+x.size
 m=x.mnemonic.lower()
 for o in x.operands:
  if o.type!=ARM_OP_MEM or o.mem.base not in regs:continue
  base=regs[o.mem.base]
  idx=regs.get(o.mem.index,0) if o.mem.index else 0
  if o.mem.index and o.mem.index not in regs:continue
  ea=(base+o.mem.disp+idx*(o.mem.scale or 1))&0xffffffff
  if ea in targets:
   kind="WRITE" if m.startswith("str") else "READ" if m.startswith("ldr") else "ACCESS"
   slot,field=targets[ea];events.append((x.address,slot,field,ea,kind,m,x.op_str))
 ops=x.operands
 if ops and ops[0].type==ARM_OP_REG:
  d=ops[0].reg
  if len(ops)>=2 and ops[1].type==ARM_OP_IMM and m.startswith("movw"):regs[d]=ops[1].imm&0xffff
  elif len(ops)>=2 and ops[1].type==ARM_OP_IMM and m.startswith("movt") and d in regs:regs[d]=((ops[1].imm&0xffff)<<16)|(regs[d]&0xffff)
  elif len(ops)>=2 and ops[1].type==ARM_OP_REG and m.startswith(("mov","movs")) and ops[1].reg in regs:regs[d]=regs[ops[1].reg]
  elif len(ops)>=3 and ops[1].type==ARM_OP_REG and ops[1].reg in regs and ops[2].type==ARM_OP_IMM and m.startswith(("add","sub")):
   regs[d]=(regs[ops[1].reg]+(ops[2].imm if m.startswith("add") else -ops[2].imm))&0xffffffff
  else:regs.pop(d,None)
for a,slot,field,ea,k,m,o in events:lines.append(f"- 0x{a:08X} slot{slot} {field} (0x{ea:08X}) {k}: {m} {o}")
if not events:lines.append("- no constant-proven field accesses")

lines += ["","## Direct control-flow references to scheduler/candidate functions",""]
targets_fn={0x08037A10:"record +0/+4 dispatcher",0x08037AB4:"two-slot +0x14 callback dispatcher",0x08037A8C:"record +0x18 setter",0x08037AA0:"record +0x1C setter",0x0802C876:"pending-state callback candidate",0x0802C7D4:"sentinel-30 callback candidate",0x08054236:"state-3 helper"}
refs=[]
for x in ins:
 if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)):continue
 for o in x.operands:
  if o.type==ARM_OP_IMM and (o.imm&~1) in targets_fn:refs.append((x.address,o.imm&~1,x.mnemonic,x.op_str))
for a,d,m,o in refs:lines.append(f"- 0x{a:08X} -> 0x{d:08X} ({targets_fn[d]}): {m} {o}")
if not refs:lines.append("- none")

lines += ["","## Focused disassembly",""]
windows=[
 (0x08037940,0x080379B0,"two-slot initializer"),
 (0x08037A10,0x08037AD4,"scheduler record dispatchers and setters"),
 (0x08040026,0x08040092,"slot0 peripheral callback reader"),
 (0x08040170,0x080401D4,"slot1 peripheral callback reader"),
 (0x0805424E,0x0805426A,"main-loop two-slot callback invocation"),
 (0x0802C876,0x0802C8CC,"candidate pending-state callback"),
 (0x08054236,0x08054250,"NDTP state-3 helper"),
 (0x08062800,0x08062B00,"possible dispatch-data region")
]
for lo,hi,label in windows:
 lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
 for x in ins:
  if lo<=x.address<hi and x.id:lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
 lines.append("")

lines += ["## Static conclusions and open questions","",
 "- 0x0805424E invokes the 0x08037AB4 dispatcher with indices 0 and 1. The dispatcher reads record+0x24, and when that byte is zero it calls record+0x14.",
 "- The candidate 0x0802C876 would be reachable through this scheduler only if its Thumb pointer is populated into 0x20000210 or 0x20000238, or if another dispatcher invokes it.",
 "- This scan distinguishes 16-slot scheduler base 0x20000354 from this second scheduler base 0x200001FC.",
 "- Absence of a constant-proven store does not exclude generic pointer-based registration, bulk copy, DMA, or an external initializer.",
 "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; field accesses={len(events)}; pointer-like words={len(ptrhits)}; region references={len(regionrefs)}.")
