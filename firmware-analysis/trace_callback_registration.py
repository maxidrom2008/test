#!/usr/bin/env python3
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS,CS_GRP_CALL
from capstone.arm import ARM_OP_IMM,ARM_OP_MEM,ARM_OP_REG
ROOT=Path("firmware-analysis"); HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"; OUT=ROOT/"callback-registration-trace.md"
ih=IntelHex(str(HEX)); mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
addrs=sorted(a for a in mem if 0x08000000<=a<0x09000000); runs=[]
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
lines=["# Callback registration and object-field trace","",f"Input: {HEX.name}; {len(ins)} instructions; {len(runs)} Flash ranges.","",
"## Exact accesses using structure offsets +0x5C and +0x60","",
"These hits are displacement-only: they do not prove all instructions refer to the same object."]
for x in ins:
 if x.id==0:continue
 for op in x.operands:
  if op.type==ARM_OP_MEM and op.mem.disp in (0x5c,0x60):
   lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str} (disp=0x{op.mem.disp:X})")
lines += ["","## Indirect call sites",""]
for x in ins:
 if x.id==0 or not x.group(CS_GRP_CALL):continue
 if x.mnemonic.lower().startswith("blx"):
  lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += ["","## Callback descriptor records at 0x0805C624","",
"Raw 7-word records at 0x1C-byte stride. Thumb code pointers are marked as callbacks; data pointers remain unclassified."]
def rd32(a):
 if all(z in mem for z in range(a,a+4)):return sum(mem[a+j]<<(8*j) for j in range(4))
 return None
for i in range(10):
 base=0x0805C624+i*0x1c
 vals=[rd32(base+j*4) for j in range(7)]
 lines.append(f"### Record {i} @ 0x{base:08X}")
 for j,v in enumerate(vals):
  if v is None:continue
  kind="Thumb code pointer" if (v&1 and 0x08000000<=(v&~1)<0x09000000) else "word/data pointer"
  lines.append(f"- +0x{j*4:02X}: 0x{v:08X} ({kind})")
lines += ["","## References to descriptor table address and callback function",""]
# Scan instruction operands for immediate constants and linear MOVW/MOVT-built values.
regs={}; prev=None
for x in ins:
 if x.id==0:regs.clear();prev=None;continue
 if prev is not None and x.address!=prev:regs.clear()
 prev=x.address+x.size
 ops=x.operands; m=x.mnemonic.lower()
 if len(ops)>=2 and ops[0].type==ARM_OP_REG:
  rd=ops[0].reg; val=None
  if m=="movw" and ops[1].type==ARM_OP_IMM:val=ops[1].imm&0xffff
  elif m=="movt" and ops[1].type==ARM_OP_IMM and rd in regs:val=((ops[1].imm&0xffff)<<16)|(regs[rd]&0xffff)
  elif m=="mov" and ops[1].type==ARM_OP_REG:val=regs.get(ops[1].reg)
  if val is not None:regs[rd]=val
  elif m.startswith(("ldr","add","sub","adr","eor","orr","bic")):regs.pop(rd,None)
 for op in ops:
  if op.type==ARM_OP_IMM and (op.imm&~1) in (0x08053224,0x0805C624):
   lines.append(f"- immediate @0x{x.address:08X}: {x.mnemonic} {x.op_str}")
  if op.type==ARM_OP_MEM and op.mem.base in regs and 0x0805C624<=regs[op.mem.base]<0x0805C740:
   lines.append(f"- table-based access @0x{x.address:08X}: base=0x{regs[op.mem.base]:08X}; {x.mnemonic} {x.op_str}")
lines += ["","## Focused call-dispatch window",""]
for lo,hi in [(0x080531B0,0x08053244),(0x0805C624,0x0805C740)]:
 lines.append(f"### 0x{lo:08X}..0x{hi:08X}")
 if lo>=0x0805C000:
  for a in range(lo,hi,4):
   v=rd32(a)
   if v is not None:lines.append(f"- 0x{a:08X}: 0x{v:08X}")
 else:
  for x in ins:
   if lo<=x.address<hi:lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += ["","## Static interpretation","",
"- 0x080531DE performs BLX through the pointer loaded from [r4+0x5C].",
"- The Thumb pointer 0x08053225 appears in the 0x0805C624 descriptor family; its owning object-construction path must be followed before equating the descriptor slot with object field +0x5C.",
"- The callback at 0x08053224 reads selector byte 0x20002C51, writes 0x20014960, then tail-branches to 0x08032FD0.",
"- This report does not infer runtime execution or mutate the firmware."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; decoded {len(ins)} instructions.")
