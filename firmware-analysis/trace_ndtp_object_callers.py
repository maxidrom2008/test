#!/usr/bin/env python3
"""Find direct calls where a materialized 0x2001F128 object pointer reaches R0-R3."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_REG
ROOT=Path("firmware-analysis")
ih=IntelHex(str(ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"))
mem={a:ih[a] for a in ih.addresses()}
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
regids={md.reg_name(i):i for i in range(1,256) if md.reg_name(i)}
def imm(x):
 return next((o.imm&0xffffffff for o in x.operands if o.type==ARM_OP_IMM),None)
lines=["# Calls receiving NDTP object pointer 0x2001F128","",
       "Static heuristic: tracks MOVW/MOVT and MOV register copies locally from each materialization; reports direct BL calls where R0-R3 still hold the object pointer. It does not prove execution or infer pointer aliases through memory.",""]
found=set()
for i,x in enumerate(ins):
 if not x.id or x.mnemonic.lower()!="movw" or len(x.operands)<2 or x.operands[0].type!=ARM_OP_REG or imm(x)!=0xF128: continue
 rd=x.operands[0].reg
 # Require matching MOVT within next 4 decoded instructions.
 jmatch=None
 for j in range(i+1,min(i+5,len(ins))):
  y=ins[j]
  if y.address>x.address+12: break
  if y.id and y.mnemonic.lower()=="movt" and y.operands and y.operands[0].type==ARM_OP_REG and y.operands[0].reg==rd and imm(y)==0x2001:
   jmatch=j; break
 if jmatch is None: continue
 regs={rd:0x2001F128}
 for y in ins[jmatch+1:min(jmatch+80,len(ins))]:
  if y.address-ins[jmatch].address>0x100: break
  if not y.id: break
  m=y.mnemonic.lower(); ops=y.operands
  if ops and ops[0].type==ARM_OP_REG:
   dest=ops[0].reg
   val=None
   if len(ops)>1 and ops[1].type==ARM_OP_REG:
    val=regs.get(ops[1].reg)
   if m=="mov" and val is not None: regs[dest]=val
   elif m.startswith(("add","sub")) and len(ops)>2 and ops[1].type==ARM_OP_REG:
    base=regs.get(ops[1].reg); n=next((o.imm for o in ops[2:] if o.type==ARM_OP_IMM),None)
    if base is not None and n is not None: regs[dest]=(base+n if m.startswith("add") else base-n)&0xffffffff
    else: regs.pop(dest,None)
   elif m.startswith(("ldr","mov","movw","movt","eor","orr","and","lsl","lsr","mul")): regs.pop(dest,None)
  if y.group(CS_GRP_CALL):
   args=[regs.get(regids.get(f"r{k}",-1)) for k in range(4)]
   if 0x2001F128 in args:
    target=imm(y)
    key=(y.address,target,tuple(args))
    if key not in found:
     found.add(key)
     lines.append(f"## Call 0x{y.address:08X} -> "+(f"0x{target&~1:08X}" if target is not None else "indirect"))
     lines.append(f"- Object materialized at 0x{x.address:08X}; call args R0-R3 = "+", ".join("—" if z is None else f"0x{z:08X}" for z in args))
     for z in ins[max(0,jmatch-2):min(len(ins),ins.index(y)+1)]:
      if z.address>=x.address and z.address<=y.address:
       lines.append(f"- 0x{z.address:08X}: {z.mnemonic} {z.op_str}")
     lines.append("")
   # Caller-saved regs no longer known.
   for r in ("r0","r1","r2","r3","r12","lr"):
            rid=regids.get(r)
            if rid is not None: regs.pop(rid,None)
  # A branch changes path; stop local linear walk after reporting it.
  elif y.group(1): # unused sentinel; kept intentionally neutral
   pass
print_count=len(found)
lines += ["## Summary","",f"- Direct calls identified with the object pointer in R0-R3: {print_count}.",
          "- A function may receive the pointer indirectly through a stored pointer, another register, or a bulk-copy descriptor; those cases need separate tracing.",
          "- No firmware bytes are modified."]
(ROOT/"ndtp-object-callers.md").write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote ndtp-object-callers.md: {print_count} direct call sites")
