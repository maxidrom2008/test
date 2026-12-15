#!/usr/bin/env python3
"""Find direct and computed writes to NDTP MSG byte 0x20015496."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-msg-writers.md"
OBJECT=0x20014EB8
FIELD=OBJECT+0x5DE
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
ih=IntelHex(str(HEX)); mem={a:ih[a] for a in ih.addresses()}
flash=sorted(a for a in mem if 0x08000000<=a<0x09000000)
runs=[]
if flash:
    lo=prev=flash[0]
    for a in flash[1:]:
        if a!=prev+1:
            if prev-lo>=8:runs.append((lo,prev+1))
            lo=a
        prev=a
    if prev-lo>=8:runs.append((lo,prev+1))
ins=[]
for lo,hi in runs: ins.extend(md.disasm(bytes(mem[a] for a in range(lo,hi)),lo))
ins.sort(key=lambda x:x.address)

def immop(x):
    return next((o.imm&0xFFFFFFFF for o in x.operands if o.type==ARM_OP_IMM),None)
def rn(reg):
    return md.reg_name(reg).lower()
def is_store(x):
    m=x.mnemonic.lower()
    return m.startswith(("str","stm","stc"))
def mem_ea(x,regs):
    for o in x.operands:
        if o.type!=ARM_OP_MEM: continue
        base=regs.get(rn(o.mem.base))
        if base is None: continue
        idx=regs.get(rn(o.mem.index)) if o.mem.index else 0
        if o.mem.index and idx is None: continue
        scale=o.mem.scale if o.mem.scale else 1
        return (base+o.mem.disp+(idx*scale if idx is not None else 0))&0xFFFFFFFF
    return None

lines=["# NDTP MSG writer and computed-address scan","",
       f"- Firmware: {HEX.name}",
       f"- NDTP object base: 0x{OBJECT:08X}",
       f"- MSG byte address: 0x{FIELD:08X} (offset +0x5DE)",
       "- This is a conservative static scan, not runtime proof.",
       "- It tracks local MOV/MOVW/MOVT/ADD/SUB register constants from each materialization; branches end a local trace to avoid crossing basic blocks.",
       "- Bulk-copy routines, indirect pointers, and memory aliases may require separate interprocedural analysis.","",
       "## Direct decoded operands with displacement +0x5DE",""]
direct=[]
for x in ins:
    if not x.id: continue
    for o in x.operands:
        if o.type==ARM_OP_MEM and o.mem.disp==0x5DE:
            direct.append(x); break
for x in direct: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
if not direct: lines.append("- none")

lines += ["","## Computed effective-address candidates from OBJECT/FIELD materializations",""]
candidates=set()
call_candidates=set()
mat_count=0
for i,x in enumerate(ins):
    if not x.id or x.mnemonic.lower()!="movw" or len(x.operands)<2 or x.operands[0].type!=ARM_OP_REG: continue
    low=immop(x)
    if low not in (OBJECT&0xFFFF,FIELD&0xFFFF): continue
    dest=rn(x.operands[0].reg)
    match=None
    for j in range(i+1,min(i+5,len(ins))):
        y=ins[j]
        if y.address>x.address+12: break
        if y.id and y.mnemonic.lower()=="movt" and y.operands and y.operands[0].type==ARM_OP_REG and rn(y.operands[0].reg)==dest and immop(y)==0x2001:
            match=j; break
    if match is None: continue
    mat_count+=1
    regs={dest:(OBJECT if low==(OBJECT&0xFFFF) else FIELD)}
    for y in ins[match+1:min(match+129,len(ins))]:
        if not y.id or y.address-ins[match].address>0x100: break
        m=y.mnemonic.lower()
        if y.group(CS_GRP_CALL):
            args=tuple(regs.get(r) for r in ("r0","r1","r2","r3"))
            if any(isinstance(v,int) and OBJECT <= v < OBJECT+0x1000 for v in args):
                call_candidates.add((y.address,immop(y),args,x.address))
            # Also flag a bounded write whose destination/length range crosses MSG.
            if isinstance(args[0],int) and isinstance(args[1],int) and args[0] <= FIELD < args[0]+max(0,args[1]):
                call_candidates.add((y.address,immop(y),args,x.address))
        if is_store(y):
            ea=mem_ea(y,regs)
            if ea is not None and ea<=FIELD<ea+4:
                candidates.add((y.address,ea,y.mnemonic,y.op_str,x.address))
        ops=y.operands
        if ops and ops[0].type==ARM_OP_REG:
            d=rn(ops[0].reg)
            val=None
            if m.startswith("mov") and len(ops)>1 and ops[1].type==ARM_OP_REG:
                val=regs.get(rn(ops[1].reg))
            elif m.startswith(("add","sub")) and len(ops)>=3 and ops[1].type==ARM_OP_REG:
                base=regs.get(rn(ops[1].reg))
                amount=next((o.imm for o in ops[2:] if o.type==ARM_OP_IMM),None)
                if base is not None and amount is not None:
                    val=(base+amount if m.startswith("add") else base-amount)&0xFFFFFFFF
            elif m.startswith(("ldr","mov","movw","movt","eor","orr","and","lsl","lsr","mul")):
                val=None
            if val is not None: regs[d]=val
            elif d in regs: regs.pop(d,None)
        if y.group(CS_GRP_CALL):
            for r in ("r0","r1","r2","r3","r12","lr"): regs.pop(r,None)
        if y.group(CS_GRP_JUMP): break
for a,ea,m,op,origin in sorted(candidates):
    lines.append(f"- store 0x{a:08X}: {m} {op}; effective range begins 0x{ea:08X}; pointer materialized at 0x{origin:08X}")
if not candidates: lines.append("- No computed store overlapping 0x20015496 found in local traces.")
lines += ["", "## Calls receiving NDTP object/interior pointers", ""]
for a,target,args,origin in sorted(call_candidates):
    def describe(v):
        if isinstance(v,int) and OBJECT <= v < OBJECT+0x1000:
            return f"object+0x{v-OBJECT:X} (0x{v:08X})"
        return str(v)
    target_text = f"0x{target:08X}" if target is not None else "indirect"
    lines.append(f"- 0x{a:08X} -> {target_text}; R0-R3=" + ", ".join(describe(v) for v in args) + f"; object materialized at 0x{origin:08X}")
if not call_candidates: lines.append("- none in local materialization traces.")

lines += ["","## Literal loads containing OBJECT/FIELD",""]
literal_hits=[]
for x in ins:
    if not x.id or not x.mnemonic.lower().startswith("ldr") or len(x.operands)<2 or x.operands[1].type!=ARM_OP_MEM: continue
    mo=x.operands[1].mem
    if rn(mo.base) not in ("pc","r15"): continue
    lit=((x.address+4)&~3)+mo.disp
    if all(a in mem for a in range(lit,lit+4)):
        v=sum(mem[lit+k]<<(8*k) for k in range(4))
        if v in (OBJECT,FIELD):
            literal_hits.append((x.address,lit,v,x.mnemonic,x.op_str))
for a,lit,v,m,op in literal_hits: lines.append(f"- 0x{a:08X}: {m} {op}; literal 0x{lit:08X}=0x{v:08X}")
if not literal_hits: lines.append("- none")

lines += ["","## Summary","",
          f"- Decoded instructions: {len(ins):,}",
          f"- OBJECT/FIELD materialization pairs scanned: {mat_count}",
          f"- Computed store candidates overlapping MSG byte: {len(candidates)}",
          f"- Direct +0x5DE operand sites: {len(direct)}",
          "- A missing candidate does not exclude generic memcpy/memset, DMA, indirect setters, or a pointer stored in RAM.",
          "- Firmware HEX was not modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; direct={len(direct)}; computed={len(candidates)}; materializations={mat_count}")
