#!/usr/bin/env python3
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB,CS_MODE_MCLASS
from capstone.arm import ARM_OP_IMM,ARM_OP_REG,ARM_OP_MEM
ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"event-flag-efd1-trace.md"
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
for s,e in runs: ins.extend(md.disasm(bytes(mem[a] for a in range(s,e)),s))
ins.sort(key=lambda x:x.address)
lines=["# Event flag 0x2001EFD1 trace","",f"Input: {HEX.name}; {len(ins)} instructions decoded.","",
"## Exact MOVW/MOVT construction and direct accesses","",
"Track MOVW/MOVT pairs linearly within contiguous code; report accesses through a register proven to hold 0x2001EFD1. Also report byte writes/reads to candidate frame-relative +0x5C fields."]
regs={}; prev=None
for x in ins:
 if x.id==0: regs.clear();prev=None;continue
 if prev is not None and x.address!=prev: regs.clear()
 prev=x.address+x.size
 ops=x.operands; m=x.mnemonic.lower()
 if len(ops)>=2 and ops[0].type==ARM_OP_REG:
  rd=ops[0].reg
  if m=="movw" and ops[1].type==ARM_OP_IMM: regs[rd]=ops[1].imm&0xffff
  elif m=="movt" and ops[1].type==ARM_OP_IMM and rd in regs: regs[rd]=((ops[1].imm&0xffff)<<16)|(regs[rd]&0xffff)
  elif m=="mov" and ops[1].type==ARM_OP_REG and ops[1].reg in regs: regs[rd]=regs[ops[1].reg]
  elif m.startswith(("ldr","add","sub","adr","eor","orr","bic","pop")): regs.pop(rd,None)
 for op in ops:
  if op.type==ARM_OP_MEM and op.mem.base in regs and regs[op.mem.base]==0x2001EFD1:
   lines.append(f"- 0x{x.address:08X}: {'WRITE' if m.startswith('str') else 'READ' if m.startswith('ldr') else 'ACCESS'} {x.mnemonic} {x.op_str}")
  if op.type==ARM_OP_IMM and (op.imm&0xffffffff)==0x2001EFD1:
   lines.append(f"- 0x{x.address:08X}: immediate address {x.mnemonic} {x.op_str}")
lines += ["","## Focused disassembly windows",""]
for lo,hi,label in [
 (0x0804A7B0,0x0804A920,"candidate frame-relative byte +0x5C writers"),
 (0x0802C880,0x0802C950,"caller that sets the event flag and downstream calls"),
 (0x08058E40,0x08058F30,"sole writer of trigger bit 0x20013C8D and global object initialization"),
 (0x08053670,0x080536E0,"downstream event dispatcher called after flag is raised"),
 (0x08054230,0x080542B0,"callee invoked immediately after 0x20014960 is set to 31"),
 (0x0802C7C0,0x0802C880,"other writers of 0x20014960"),
 (0x0803EAE0,0x0803EB90,"additional writer of 0x20014960"),
 (0x0803F050,0x0803F0B0,"clear and range-gate continuation for 0x20014960"),
 (0x08049EC0,0x08049F50,"candidate object byte writer at +0x5C"),
 (0x08057700,0x080577B0,"candidate object pointer-pair writer at +0x5C"),
 (0x080530C0,0x08053180,"dispatcher prologue and R4 object setup"),
 (0x0804FD40,0x0804FE20,"second reader of global object pointer 0x200148B4"),
 (0x08046470,0x08046520,"candidate writer of global callback object pointer"),
 (0x080507A0,0x08050980,"candidate writer context in neighboring routines"),
 (0x08051FC0,0x08052060,"candidate global object pointer reader/writer"),
 (0x0802CB40,0x0802CBA0,"candidate global object pointer reader/writer"),
 (0x08032490,0x08032520,"state handler called after flag is raised"),
 (0x0803BD80,0x0803BE80,"prologue and callers context of event flag setter"),
 (0x0803BE80,0x0803BF80,"writer of global event flag 0x2001EFD1 and surrounding routine"),
 (0x0803EB90,0x0803EC20,"preceding event routine setup"),
 (0x0803EF00,0x0803F080,"event flag read and message-code gate"),
 (0x0803F180,0x0803F240,"event routine exit/cleanup"),
 (0x08053220,0x08053248,"selector callback"),
 (0x0803BE80,0x0803BF80,"global event flag writer and surrounding routine"),
 (0x08053180,0x08053210,"indirect dispatch and object pointer"),
]:
 lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
 for x in ins:
  if lo<=x.address<hi: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
 lines.append("")
lines += ["## Direct accesses to trigger bit at 0x20013C8D",""]
regs={}; prev=None
for x in ins:
 if x.id==0: regs.clear();prev=None;continue
 if prev is not None and x.address!=prev: regs.clear()
 prev=x.address+x.size
 ops=x.operands; m=x.mnemonic.lower()
 if len(ops)>=2 and ops[0].type==ARM_OP_REG:
  rd=ops[0].reg
  if m=="movw" and ops[1].type==ARM_OP_IMM: regs[rd]=ops[1].imm&0xffff
  elif m=="movt" and ops[1].type==ARM_OP_IMM and rd in regs: regs[rd]=((ops[1].imm&0xffff)<<16)|(regs[rd]&0xffff)
  elif m=="mov" and ops[1].type==ARM_OP_REG and ops[1].reg in regs: regs[rd]=regs[ops[1].reg]
  elif m.startswith("add") and ops[1].type==ARM_OP_REG and ops[1].reg in regs and len(ops)>=3 and ops[2].type==ARM_OP_IMM: regs[rd]=(regs[ops[1].reg]+ops[2].imm)&0xffffffff
  else: regs.pop(rd,None)
 for op in ops:
  if op.type==ARM_OP_MEM and op.mem.base in regs and ((regs[op.mem.base]+op.mem.disp)&0xffffffff) in (0x20013C8D,0x200148B4):
   lines.append(f"- 0x{x.address:08X}: {'WRITE' if m.startswith('str') else 'READ' if m.startswith('ldr') else 'ACCESS'} {x.mnemonic} {x.op_str}")
lines += ["", "## Direct control-flow references to event flag setter",""]
refs=[]
for x in ins:
 if x.id==0: continue
 if x.mnemonic.lower().startswith(("bl","b")):
  for op in x.operands:
   if op.type==ARM_OP_IMM and (op.imm&~1)==0x0803BF06:
    refs.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += refs if refs else ["- no direct immediate branch/call reference found"]
lines += ["", "## Raw Flash occurrences of 0x2001EFD1",""]
needle=(0x2001EFD1).to_bytes(4,"little"); raw=bytes(mem.get(a,0xff) for a in range(min(addrs),max(addrs)+1));p=0
while True:
 p=raw.find(needle,p)
 if p<0:break
 lines.append(f"- 0x{min(addrs)+p:08X}");p+=1
lines += ["","## Guardrails","",
"- A frame-relative access is not assigned to 0x2001EFD1 unless the frame base is proven.",
"- Static references do not establish runtime branch execution.",
"- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}.")
