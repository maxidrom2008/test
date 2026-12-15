#!/usr/bin/env python3
"""Find writers and indirect invocations for NDTP object/global callback fields."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_CC_AL, ARM_CC_INVALID

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-object-callbacks.md"
OBJECT=0x20014EB8
GLOBAL=0x200140B0
FIELDS=((OBJECT,0x5C0,"object+0x5C0"),(GLOBAL,0x5B8,"global+0x5B8"))
SEEDS={
    0x0804AFC0:{"r0":("const",OBJECT)},
    0x0804AF90:{"r0":("const",OBJECT)},
    0x0804B084:{"r4":("const",OBJECT)},
    0x0804AFFC:{"r4":("const",OBJECT),"r7":("const",GLOBAL)},
}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS);md.detail=True;md.skipdata=True
ih=IntelHex(str(HEX));mem={a:ih[a] for a in ih.addresses()}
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
for lo,hi in runs:ins.extend(md.disasm(bytes(mem[a] for a in range(lo,hi)),lo))
ins.sort(key=lambda x:x.address)

def rn(r):return md.reg_name(r).lower()
def imm(x):return next((o.imm&0xFFFFFFFF for o in x.operands if o.type==ARM_OP_IMM),None)
def condjump(x):
    m=x.mnemonic.lower()
    return m.startswith(("cbz","cbnz")) or x.cc not in (ARM_CC_AL,ARM_CC_INVALID)
def textv(v):
    if v is None:return "unknown"
    if v[0]=="const":return f"0x{v[1]:08X}"
    if v[0]=="cb":return f"callback loaded from {v[1]}"
    return str(v)

def scan(start,initial,origin):
    regs=dict(initial);writes=[];reads=[];calls=[]
    si=next((i for i,x in enumerate(ins) if x.address==start),None)
    if si is None:return writes,reads,calls
    for x in ins[si:si+220]:
        if not x.id or x.address-start>0x300:break
        ops=x.operands;m=x.mnemonic.lower()
        loaded_callback=None
        for o in ops:
            if o.type!=ARM_OP_MEM:continue
            base=regs.get(rn(o.mem.base))
            if not base or base[0]!="const":continue
            ea=(base[1]+o.mem.disp)&0xFFFFFFFF
            for b,off,label in FIELDS:
                if ea==b+off:
                    if m.startswith("str"):
                        src=rn(ops[0].reg) if ops and ops[0].type==ARM_OP_REG else "?"
                        writes.append((x.address,label,x.mnemonic,x.op_str,textv(regs.get(src)),origin))
                    elif m.startswith("ldr"):
                        reads.append((x.address,label,x.mnemonic,x.op_str,origin))
                        loaded_callback=label
        # Register dataflow; don't clobber on branches, compares, stores or calls.
        readonly=m.startswith(("str","stm","cmp","cmn","tst","teq","cbz","cbnz","b","bl","bx","push","pop","it","nop","svc","bkpt"))
        if ops and ops[0].type==ARM_OP_REG and not readonly:
            d=rn(ops[0].reg);val=None
            if loaded_callback is not None:val=("cb",loaded_callback)
            elif m=="mov" and len(ops)>1 and ops[1].type==ARM_OP_REG:val=regs.get(rn(ops[1].reg))
            elif m.startswith("movw"):val=("lo",imm(x))
            elif m.startswith("movt"):
                prev=regs.get(d)
                val=("const",((prev[1]&0xffff)|((imm(x)&0xffff)<<16))) if prev and prev[0]=="lo" else None
            elif m.startswith(("add","sub")) and len(ops)>=3 and ops[1].type==ARM_OP_REG:
                base=regs.get(rn(ops[1].reg))
                if ops[2].type==ARM_OP_IMM and base and base[0]=="const":
                    val=("const",(base[1]+ops[2].imm if m.startswith("add") else base[1]-ops[2].imm)&0xFFFFFFFF)
            elif m.startswith(("ldr","ldrh","ldrb","ldrsb","ldrsh")):val=None
            if val is not None:regs[d]=val
            elif d in regs:regs.pop(d,None)
        if x.group(CS_GRP_CALL):
            if m=="blx" and ops and ops[0].type==ARM_OP_REG:
                v=regs.get(rn(ops[0].reg))
                if v and v[0]=="cb":
                    args=[textv(regs.get(f"r{k}")) for k in range(4)]
                    calls.append((x.address,v[1],tuple(args),origin))
            for r in ("r0","r1","r2","r3","r12","lr"):regs.pop(r,None)
        if x.group(CS_GRP_JUMP) and not condjump(x):break
    return writes,reads,calls

lines=["# NDTP object/global callback fields","",
       f"- NDTP object: 0x{OBJECT:08X}; object callback field +0x5C0 = 0x{OBJECT+0x5C0:08X}.",
       f"- Global context: 0x{GLOBAL:08X}; global callback field +0x5B8 = 0x{GLOBAL+0x5B8:08X}.",
       "- Known setup zeroes both regions before the callback sites are tested.",
       "- Scan tracks local base-register constants and BLX of pointers loaded from these fields.",""]
allw=[];allr=[];allc=[]
for i,x in enumerate(ins):
    if not x.id or x.mnemonic.lower()!="movw" or len(x.operands)<2 or x.operands[0].type!=ARM_OP_REG:continue
    low=imm(x);base=next((b for b,_,_ in FIELDS if (b&0xffff)==low),None)
    if base is None:continue
    reg=rn(x.operands[0].reg);mt=None
    for y in ins[i+1:i+5]:
        if y.address>x.address+12:break
        if y.id and y.mnemonic.lower()=="movt" and y.operands and y.operands[0].type==ARM_OP_REG and rn(y.operands[0].reg)==reg and imm(y)==(base>>16):mt=y;break
    if mt:
        w,r,c=scan(mt.address+4,{reg:("const",base)},x.address);allw+=w;allr+=r;allc+=c
for start,seed in SEEDS.items():
    w,r,c=scan(start,seed,start);allw+=w;allr+=r;allc+=c

lines += ["## Stores to callback fields",""]
uniq={}
for x in allw:uniq[(x[0],x[1])]=x
for a,label,m,op,src,origin in sorted(uniq.values()):
    lines.append(f"- 0x{a:08X}: {m} {op}; {label}; source={src}; trace origin 0x{origin:08X}")
if not uniq:lines.append("- no local direct stores found")

lines += ["","## Loads from callback fields",""]
seen=set()
for a,label,m,op,origin in allr:
    if (a,label) in seen:continue
    seen.add((a,label));lines.append(f"- 0x{a:08X}: {m} {op}; loads {label}; origin 0x{origin:08X}")
if not seen:lines.append("- none")

lines += ["","## Indirect callback invocations",""]
seen=set()
for a,label,args,origin in allc:
    if (a,label) in seen:continue
    seen.add((a,label));lines.append(f"- 0x{a:08X}: BLX callback from {label}; R0-R3={', '.join(args)}; origin 0x{origin:08X}")
if not seen:lines.append("- none tracked")

lines += ["","## Interpretation limits","",
          "- A missing local store does not exclude interprocedural descriptor setup, DMA or aliases.",
          "- The callback target may be set through a generic setter or table copy outside the tracked windows.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; stores={len(uniq)}; loads={len(seen)}")
