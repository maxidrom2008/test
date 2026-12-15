#!/usr/bin/env python3
"""Trace NDTP slot pointer and callback field registration."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_SFT_LSL, ARM_CC_AL, ARM_CC_INVALID

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-slot-callback-trace.md"
OBJECT=0x20014EB8
CALLBACK_OFFSETS=(0x08,0x14,0x20)
CALLBACK_ADDRS=tuple(OBJECT+x for x in CALLBACK_OFFSETS)
SEEDS={
    0x0804AFC0: {"r0":("const",OBJECT)},
    0x0804AF90: {"r0":("const",OBJECT)},
    0x0804F454: {"r0":("const",OBJECT)},
    0x0804E2C2: {"r4":("const",OBJECT)},
    0x08043710: {"r0":("const",OBJECT)},
    0x0804D190: {"r1":("const",OBJECT)},
}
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
byaddr={x.address:x for x in ins if x.id}

def regname(r): return md.reg_name(r).lower()
def imm(x): return next((o.imm&0xFFFFFFFF for o in x.operands if o.type==ARM_OP_IMM),None)
def is_store(x): return x.mnemonic.lower().startswith(("str","stm"))
def is_conditional_jump(x):
    m=x.mnemonic.lower()
    return m.startswith(("cbz","cbnz")) or x.cc not in (ARM_CC_AL,ARM_CC_INVALID)
def expr_text(v):
    if v is None:return "unknown"
    if v[0]=="const":return f"0x{v[1]:08X}"
    if v[0]=="idx":return "index(from object+0x64)"
    if v[0]=="scaled":return f"{v[1]}*index"
    if v[0]=="slot":return f"object+12*index+0x{v[1]:X}"
    return str(v)

def scan(start,initial,origin):
    regs=dict(initial); found=[]; accesses=[]; count=0
    start_i=next((i for i,x in enumerate(ins) if x.address==start),None)
    if start_i is None:return found,accesses
    for x in ins[start_i:start_i+180]:
        if not x.id or x.address-start>0x240:break
        count+=1
        ops=x.operands; m=x.mnemonic.lower()
        # Detect memory reads/writes before updating destination registers.
        for o in ops:
            if o.type!=ARM_OP_MEM:continue
            base=regs.get(regname(o.mem.base))
            disp=o.mem.disp
            ea=None
            if base and base[0]=="const": ea=(base[1]+disp)&0xFFFFFFFF
            elif base and base[0]=="slot": ea=("slot",base[1]+disp)
            if ea is not None:
                if isinstance(ea,int) and OBJECT<=ea<OBJECT+0x70 and disp in (0x60,0x64):
                    accesses.append((x.address,m,x.op_str,ea,is_store(x),origin))
                callback=False; label=""
                if isinstance(ea,int) and ea in CALLBACK_ADDRS:
                    callback=True; label=f"0x{ea:08X}"
                elif isinstance(ea,tuple) and ea[0]=="slot" and ea[1]==8:
                    callback=True; label="object+12*index+8"
                if callback and is_store(x):
                    src=regname(ops[0].reg) if ops and ops[0].type==ARM_OP_REG else "?"
                    val=regs.get(src)
                    found.append((x.address,x.mnemonic,x.op_str,label,expr_text(val),origin))
        # Track LDRB of the slot index from object+0x64.
        if ops and ops[0].type==ARM_OP_REG:
            d=regname(ops[0].reg); val=None
            if m.startswith("ldrb") and len(ops)>1 and ops[1].type==ARM_OP_MEM:
                mo=ops[1].mem; base=regs.get(regname(mo.base))
                if base==("const",OBJECT) and mo.disp==0x64: val=("idx",)
            elif m=="mov" and len(ops)>1 and ops[1].type==ARM_OP_REG:
                val=regs.get(regname(ops[1].reg))
            elif m.startswith(("add","sub")) and len(ops)>=3:
                a=ops[1]; b=ops[2]
                av=regs.get(regname(a.reg)) if a.type==ARM_OP_REG else None
                if b.type==ARM_OP_IMM and av and av[0]=="slot":
                    off=av[1]+(b.imm if m.startswith("add") else -b.imm)
                    val=("slot",off)
                elif b.type==ARM_OP_REG:
                    bv=regs.get(regname(b.reg)); shift=b.shift.value if b.shift.type==ARM_SFT_LSL else 0
                    if av==("idx",) and bv==("idx",) and shift==1 and m.startswith("add"):
                        val=("scaled",3)
                    elif av==("const",OBJECT) and bv==("scaled",3) and shift==2 and m.startswith("add"):
                        val=("slot",0)
                    elif av and av[0]=="const" and bv and bv[0]=="const" and shift==0:
                        val=("const",(av[1]+bv[1] if m.startswith("add") else av[1]-bv[1])&0xFFFFFFFF)
            elif m.startswith(("movw","movt","ldr","ldrh","ldrsb","eor","orr","and","lsl","lsr","mul")):
                val=None
            if val is not None:regs[d]=val
            elif d in regs:regs.pop(d,None)
        if x.group(CS_GRP_CALL):
            for r in ("r0","r1","r2","r3","r12","lr"):regs.pop(r,None)
        if x.group(CS_GRP_JUMP) and not is_conditional_jump(x):break
    return found,accesses

lines=["# NDTP slot/callback registration trace","",
       f"- Firmware: {HEX.name}",
       f"- Object base: 0x{OBJECT:08X}",
       "- Caller computes slot = object + 12*index, stores it at [object+0x60], and task handler reads callback from [slot+8].",
       "- For index 0..2, callback fields are object offsets +0x08, +0x14, +0x20.",
       "- Local symbolic scan tracks the index expression, MOV aliases and immediate offsets; it stops at unconditional control transfers.","",
       "## Callback slot addresses",""]
for off,addr in zip(CALLBACK_OFFSETS,CALLBACK_ADDRS):lines.append(f"- object+0x{off:X} = 0x{addr:08X}")
lines += ["","## Direct materializations of callback slot addresses",""]
mats=[]
for i,x in enumerate(ins):
    if not x.id or x.mnemonic.lower()!="movw" or len(x.operands)<2 or x.operands[0].type!=ARM_OP_REG:continue
    low=imm(x)
    if low not in [a&0xffff for a in CALLBACK_ADDRS]:continue
    reg=regname(x.operands[0].reg)
    for y in ins[i+1:i+5]:
        if y.address>x.address+12:break
        if y.id and y.mnemonic.lower()=="movt" and y.operands and y.operands[0].type==ARM_OP_REG and regname(y.operands[0].reg)==reg and imm(y)==0x2001:
            value=0x20010000|low;mats.append((x.address,y.address,value));break
for a,b,v in mats:lines.append(f"- 0x{a:08X}/0x{b:08X}: materializes 0x{v:08X}")
if not mats:lines.append("- none")

lines += ["","## Writes to callback fields from object-base traces",""]
allwrites=[]; allaccess=[]
# Scan every materialization of the object base.
for i,x in enumerate(ins):
    if not x.id or x.mnemonic.lower()!="movw" or len(x.operands)<2 or x.operands[0].type!=ARM_OP_REG or imm(x)!=(OBJECT&0xffff):continue
    reg=regname(x.operands[0].reg); mt=None
    for y in ins[i+1:i+5]:
        if y.address>x.address+12:break
        if y.id and y.mnemonic.lower()=="movt" and y.operands and y.operands[0].type==ARM_OP_REG and regname(y.operands[0].reg)==reg and imm(y)==0x2001:mt=y;break
    if mt:
        w,a=scan(mt.address+4,{reg:("const",OBJECT)},x.address);allwrites.extend(w);allaccess.extend(a)
# Seed important callees/basic blocks where object pointer arrives as an argument.
for start,seed in SEEDS.items():
    w,a=scan(start,seed,start);allwrites.extend(w);allaccess.extend(a)
seen=set()
for a,m,op,label,src,origin in sorted(allwrites):
    key=(a,label)
    if key in seen:continue
    seen.add(key);lines.append(f"- 0x{a:08X}: {m} {op}; destination {label}; source {src}; trace origin 0x{origin:08X}")
if not seen:lines.append("- no local direct store to callback slots found")

lines += ["","## Accesses to object slot/index fields +0x60/+0x64",""]
seen=set()
for a,m,op,ea,store,origin in sorted(allaccess):
    key=(a,ea,store)
    if key in seen:continue
    seen.add(key);lines.append(f"- 0x{a:08X}: {m} {op}; {'WRITE' if store else 'READ'} object+0x{ea-OBJECT:X}; trace origin 0x{origin:08X}")
if not seen:lines.append("- no tracked +0x60/+0x64 accesses in local traces")

lines += ["","## Direct decoded memory operands at callback offsets",""]
direct=[]
for x in ins:
    if not x.id:continue
    for o in x.operands:
        if o.type==ARM_OP_MEM and o.mem.disp in CALLBACK_OFFSETS:
            direct.append(x);break
for x in direct:lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
if not direct:lines.append("- none (base register identity requires dataflow)")

lines += ["","## Summary","",
          f"- Decoded instructions: {len(ins):,}",
          f"- Direct callback-slot materializations: {len(mats)}",
          f"- Unique callback-slot store sites: {len(seen)}" if False else f"- Callback-slot store candidates: {len({(w[0],w[3]) for w in allwrites})}",
          f"- Tracked object+0x60/+0x64 accesses: {len(allaccess)}",
          "- A missing local store does not exclude descriptor copies, memcpy, indirect writes or initialization outside the selected seeds.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; callback writes={len(allwrites)}; slot field accesses={len(allaccess)}")
