#!/usr/bin/env python3
"""Trace bulk memory calls with conservative Thumb constant propagation and explicit object seeds."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_JUMP, CS_GRP_RET
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_OP_MEM, ARM_REG_R0, ARM_REG_R1, ARM_REG_R2, ARM_REG_R4, ARM_REG_R5, ARM_REG_R8, ARM_REG_R12, ARM_REG_LR

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-bulk-copy-trace.md"
HELPERS={0x08020D78:"memcpy",0x08020E02:"memmove",0x08020F0A:"memset"}
OBJECTS={"NDTP":(0x20014EB8,0x20014EB8+0x700),"event/RMC":(0x2001DF58,0x2001DF58+0x700)}
MSG_ADDRS={"NDTP MSG":0x20014EB8+0x5DE,"event MSG":0x2001DF58+0x5DE}
# Seeds are proven function-entry arguments from the CFG/caller reports.
SEEDS={
 0x0804AF90:{ARM_REG_R0:0x20014EB8}, # NDTP object is passed to the object clear routine.
 0x0804CBB0:{ARM_REG_R1:0x20014EB8}, # caller provenance: R1 is the NDTP object.
 0x0802DA5E:{ARM_REG_R1:0x20014EB8},
 0x08043710:{ARM_REG_R0:0x20014EB8},
 0x804D200:{ARM_REG_R4:0x20014EB8},
 0x804D27E:{ARM_REG_R4:0x20014EB8},
 0x804D426:{ARM_REG_R4:0x20014EB8},
 0x804D472:{ARM_REG_R4:0x20014EB8},
 0x804D4AC:{ARM_REG_R4:0x20014EB8},
 0x804D4F2:{ARM_REG_R4:0x20014EB8},
 0x804D524:{ARM_REG_R4:0x20014EB8},
 0x804D562:{ARM_REG_R4:0x20014EB8},
 0x804D57E:{ARM_REG_R4:0x20014EB8},
 0x804D5A2:{ARM_REG_R4:0x20014EB8},
 0x804D5DA:{ARM_REG_R4:0x20014EB8},
 0x804D5FE:{ARM_REG_R4:0x20014EB8},
 0x804D61A:{ARM_REG_R4:0x20014EB8},
 0x804D650:{ARM_REG_R4:0x20014EB8},
 0x804D678:{ARM_REG_R4:0x20014EB8},
 0x804D692:{ARM_REG_R4:0x20014EB8},
 0x804D6B8:{ARM_REG_R4:0x20014EB8},
 0x804D6DA:{ARM_REG_R4:0x20014EB8},
 0x804D6FE:{ARM_REG_R4:0x20014EB8},
 0x804D70A:{ARM_REG_R4:0x20014EB8},
 0x804D730:{ARM_REG_R4:0x20014EB8},
 0x804D75A:{ARM_REG_R4:0x20014EB8},
 0x0803DE8E:{ARM_REG_R0:0x20014EB8},
 0x0803DF0E:{ARM_REG_R0:0x20014EB8},
 0x08036588:{ARM_REG_R0:0x20014EB8},
 0x08034004:{ARM_REG_R0:0x20014EB8},
 0x0803EBF0:{ARM_REG_R8:0x2001DF58},
 0x0804F610:{ARM_REG_R0:0x20014E58},
 0x0804F7E2:{ARM_REG_R0:0x2001DF58},
}
ih=IntelHex(str(HEX)); mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
addrs=sorted(a for a in mem if 0x08000000<=a<0x09000000)
runs=[]
if addrs:
 lo=prev=addrs[0]
 for a in addrs[1:]:
  if a!=prev+1:
   if prev-lo>=8:runs.append((lo,prev+1))
   lo=a
  prev=a
 if prev-lo>=8:runs.append((lo,prev+1))
ins=[]
for lo,hi in runs: ins.extend(md.disasm(bytes(mem[a] for a in range(lo,hi)),lo))
ins.sort(key=lambda x:x.address)

def read_word(a):
 if all(k in mem for k in range(a,a+4)):
  return sum(mem[a+i]<<(8*i) for i in range(4))
 return None

def reg_write(x,regs):
 ops=x.operands
 if not ops or ops[0].type!=ARM_OP_REG:return
 d=ops[0].reg; m=x.mnemonic.lower()
 if len(ops)>=2 and ops[1].type==ARM_OP_IMM:
  v=ops[1].imm&0xffffffff
  if m=="movw":regs[d]=v&0xffff;return
  if m=="movt" and d in regs:regs[d]=((v&0xffff)<<16)|(regs[d]&0xffff);return
  if m in ("mov","movs","adr"):regs[d]=v;return
 if len(ops)>=2 and ops[1].type==ARM_OP_REG:
  s=ops[1].reg
  if m in ("mov","movs") and s in regs:regs[d]=regs[s];return
  if m.startswith(("add","sub")) and s in regs and len(ops)>=3:
   b=None
   if ops[2].type==ARM_OP_IMM:b=ops[2].imm
   elif ops[2].type==ARM_OP_REG and ops[2].reg in regs:
    b=regs[ops[2].reg]
    if ops[2].shift.type:b=(b<<ops[2].shift.value)&0xffffffff
   if b is not None:
    regs[d]=(regs[s]+(b if m.startswith("add") else -b))&0xffffffff;return
 if len(ops)>=2 and ops[1].type==ARM_OP_MEM and m.startswith("ldr"):
  base=ops[1].mem.base
  if md.reg_name(base).lower() in ("pc","r15"):
   lit=((x.address+4)&~3)+ops[1].mem.disp
   v=read_word(lit)
   if v is not None:regs[d]=v;return
  if base in regs and not ops[1].mem.index:
   ea=(regs[base]+ops[1].mem.disp)&0xffffffff
   v=read_word(ea)
   if v is not None:regs[d]=v;return
 regs.pop(d,None)

def obj_name(p):
 if p is None:return None
 for name,(lo,hi) in OBJECTS.items():
  if lo<=p<hi:return name
 return None

def overlaps(a,n,b):
 return a is not None and n is not None and a < b+1 and a+n > b

events=[]; regs={}; prev=None
for x in ins:
 if not x.id:
  regs.clear();prev=None;continue
 if prev is not None and x.address!=prev:regs.clear()
 prev=x.address+x.size
 if x.address in SEEDS:
  regs.clear();regs.update(SEEDS[x.address])
 m=x.mnemonic.lower()
 if m.startswith("bl") and x.operands and x.operands[0].type==ARM_OP_IMM:
  target=x.operands[0].imm&0xffffffff
  if target in HELPERS and not (0x08020D78<=x.address<0x08020F70):
   dst=regs.get(ARM_REG_R0); src=regs.get(ARM_REG_R1); count=regs.get(ARM_REG_R2)
   name=HELPERS[target]
   if name=="memset": size=src; fill=0
   else:size=count;fill=None
   dn=obj_name(dst);sn=obj_name(src)
   dest_ndtp=overlaps(dst,size,MSG_ADDRS["NDTP MSG"])
   source_event=overlaps(src,size,MSG_ADDRS["event MSG"])
   source_ndtp=overlaps(src,size,MSG_ADDRS["NDTP MSG"])
   dest_event=overlaps(dst,size,MSG_ADDRS["event MSG"])
   cl=[]
   if dest_ndtp:cl.append("destination overlaps NDTP MSG")
   if source_event:cl.append("source overlaps event-object MSG")
   if source_ndtp:cl.append("source overlaps NDTP MSG")
   if dest_event:cl.append("destination overlaps event-object MSG")
   if dn and sn:cl.append("copy between tracked object ranges")
   if not cl:cl.append("no statically proven MSG overlap")
   events.append((x.address,name,dst,src,size,fill,dn,sn,"; ".join(cl)))
  for rid in (ARM_REG_R0,ARM_REG_R1,ARM_REG_R2,ARM_REG_R12,ARM_REG_LR):regs.pop(rid,None)
  continue
 # Branches and returns break the linear path; don't leak register facts into another CFG arm.
 if CS_GRP_JUMP in x.groups or CS_GRP_RET in x.groups:
  regs.clear()
  continue
 reg_write(x,regs)

lines=["# NDTP bulk-copy and zero-fill call trace","",
 f"- Firmware: {HEX.name}",
 f"- Decoded Thumb instructions: {len(ins):,}; flash ranges: {len(runs)}.",
 "- Helpers: 0x08020D78 memcpy (R0=dst,R1=src,R2=len); 0x08020E02 memmove (same ABI); 0x08020F0A zero-fill (R0=dst,R1=len).",
 "- NDTP object range: 0x20014EB8..0x200155B7; MSG byte: 0x20015496.",
 "- Event/RMC object range: 0x2001DF58..0x2001E657; MSG byte: 0x2001E536.",
 "- Conservative straight-line constant propagation; branch edges are not merged.",
 "- Seeded proven function arguments: "+", ".join(f"0x{a:08X}" for a in sorted(SEEDS))+".",""]
for name in HELPERS.values():
 rows=[e for e in events if e[1]==name]
 lines += [f"## {name} calls ({len(rows)})",""]
 if rows:
  lines += ["| Callsite | R0 destination | R1 source/length | R2 length | Destination object | Source object | Classification |","|---:|---:|---:|---:|---|---|---|"]
  for a,n,dst,src,size,fill,dn,sn,cl in rows:
   fmt=lambda v:"unknown" if v is None else f"0x{v:08X}"
   extra=f"; fill=0x{fill:02X}" if fill is not None else ""
   lines.append(f"| 0x{a:08X} | {fmt(dst)} | {fmt(src)}{extra} | {fmt(size) if n!='memset' else 'n/a'} | {dn or '-'} | {sn or '-'} | {cl} |")
 else:lines.append("- No direct calls found.")
 lines.append("")
hits=[e for e in events if "overlaps" in e[8]]
lines += ["## MSG-overlap candidates",""]
if hits:
 for a,n,dst,src,size,fill,dn,sn,cl in hits:
  lines.append(f"- 0x{a:08X} ({n}): R0={dst!r}, R1={src!r}, size={size!r}, fill={fill!r}; {cl}.")
else:lines.append("- No call with statically proven source/destination overlap of either MSG byte.")
lines += ["","## Limits","",
 "- This pass does not infer arbitrary pointers loaded from mutable RAM, callback arguments, DMA descriptors or interprocedural aliases.",
 "- Function seeds are limited to the proven entry arguments listed above; other callers may pass different objects.",
 "- A no-hit result is not proof that no bulk copy exists.",
 "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print("Wrote",OUT,"bulk calls",len(events))
