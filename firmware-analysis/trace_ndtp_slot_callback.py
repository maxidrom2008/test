#!/usr/bin/env python3
"""Trace NDTP slot pointer storage, callback loads, and calls receiving slot pointers."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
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
    0x0802DA5E: {"r1":("const",OBJECT)},
    0x0804CBB0: {"r1":("const",OBJECT)},
    0x0804E2F0: {"r0":("const",OBJECT)},
    0x0804E714: {"r1":("const",OBJECT)},
    0x0804B08C: {"r0":("const",OBJECT)},
}
MEMORY_SEEDS={0x08043710:{OBJECT+0x60:("slot",0)}}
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
    if v[0]=="callback":return f"callback loaded from slot+0x{v[1]:X}"
    return str(v)

def scan(start,initial,origin,memory_init=None):
    regs=dict(initial); memory=dict(memory_init or {})
    writes=[]; accesses=[]; calls=[]; callback_reads=[]
    start_i=next((i for i,x in enumerate(ins) if x.address==start),None)
    if start_i is None:return writes,accesses,calls,callback_reads
    for x in ins[start_i:start_i+360]:
        if not x.id or x.address-start>0x500:break
        ops=x.operands; m=x.mnemonic.lower()
        # Memory effects first; support local store/load of [object+0x60].
        loaded=None
        for o in ops:
            if o.type!=ARM_OP_MEM:continue
            base=regs.get(regname(o.mem.base)); disp=o.mem.disp
            ea=None
            if base and base[0]=="const":ea=(base[1]+disp)&0xFFFFFFFF
            elif base and base[0]=="slot":ea=("slot",base[1]+disp)
            if ea is None:continue
            if isinstance(ea,int) and ea in (OBJECT+0x60,OBJECT+0x64):
                accesses.append((x.address,m,x.op_str,ea,is_store(x),origin))
            if isinstance(ea,int) and ea==OBJECT+0x60:
                if is_store(x) and ops and ops[0].type==ARM_OP_REG:
                    memory[ea]=regs.get(regname(ops[0].reg))
                elif not is_store(x) and m.startswith("ldr"):
                    loaded=memory.get(ea)
            if isinstance(ea,tuple) and ea[0]=="slot" and ea[1]==8:
                if is_store(x):
                    src=regname(ops[0].reg) if ops and ops[0].type==ARM_OP_REG else "?"
                    writes.append((x.address,x.mnemonic,x.op_str,"object+12*index+8",expr_text(regs.get(src)),origin))
                elif m.startswith("ldr"):
                    callback_reads.append((x.address,x.op_str,origin))
                    loaded=("callback",8)
            if isinstance(ea,int) and ea in CALLBACK_ADDRS and is_store(x):
                src=regname(ops[0].reg) if ops and ops[0].type==ARM_OP_REG else "?"
                writes.append((x.address,x.mnemonic,x.op_str,f"0x{ea:08X}",expr_text(regs.get(src)),origin))
        # Track only instructions that actually write operand 0. Branches,
        # compares, tests, stores and BLX use operand 0 as an input and must
        # not destroy the symbolic callback pointer.
        readonly = (m.startswith(("str","stm","cmp","cmn","tst","teq","cbz","cbnz",
                                  "b","bl","bx","push","pop","it","nop","svc","bkpt")))
        if ops and ops[0].type==ARM_OP_REG and not readonly:
            d=regname(ops[0].reg); val=None
            if loaded is not None:val=loaded
            elif m.startswith("ldrb") and len(ops)>1 and ops[1].type==ARM_OP_MEM:
                mo=ops[1].mem; base=regs.get(regname(mo.base))
                if base==("const",OBJECT) and mo.disp==0x64:val=("idx",)
            elif m=="mov" and len(ops)>1 and ops[1].type==ARM_OP_REG:
                val=regs.get(regname(ops[1].reg))
            elif m.startswith(("add","sub")) and len(ops)>=3:
                a=ops[1]; b=ops[2]
                av=regs.get(regname(a.reg)) if a.type==ARM_OP_REG else None
                if b.type==ARM_OP_IMM and av and av[0] in ("slot","const"):
                    basev=av[1]
                    off=(basev+b.imm if m.startswith("add") else basev-b.imm)&0xFFFFFFFF
                    val=("slot",off) if av[0]=="slot" else ("const",off)
                elif b.type==ARM_OP_REG:
                    bv=regs.get(regname(b.reg)); shift=b.shift.value if b.shift.type==ARM_SFT_LSL else 0
                    if av==("idx",) and bv==("idx",) and shift==1 and m.startswith("add"):val=("scaled",3)
                    elif av==("const",OBJECT) and bv==("scaled",3) and shift==2 and m.startswith("add"):val=("slot",0)
                    elif av and av[0]=="const" and bv and bv[0]=="const" and shift==0:
                        val=("const",(av[1]+bv[1] if m.startswith("add") else av[1]-bv[1])&0xFFFFFFFF)
            elif m.startswith(("movw","movt","ldr","ldrh","ldrsb","eor","orr","and","lsl","lsr","mul")):
                val=None
            if val is not None:regs[d]=val
            elif d in regs:regs.pop(d,None)
        if x.group(CS_GRP_CALL):
            args=[regs.get(f"r{k}") for k in range(4)]
            if any(v and v[0] in ("slot","callback") for v in args):
                target=imm(x)
                calls.append((x.address,target,tuple(expr_text(v) for v in args),origin))
            if m=="blx" and len(ops)>0 and ops[0].type==ARM_OP_REG:
                target_expr=regs.get(regname(ops[0].reg))
                if target_expr and target_expr[0]=="callback":
                    calls.append((x.address,None,tuple(expr_text(v) for v in args),origin))
            for r in ("r0","r1","r2","r3","r12","lr"):regs.pop(r,None)
        if x.group(CS_GRP_RET):break
        if x.group(CS_GRP_JUMP) and not is_conditional_jump(x):break
    return writes,accesses,calls,callback_reads

lines=["# NDTP slot/callback registration trace","",
       f"- Firmware: {HEX.name}",
       f"- Object base: 0x{OBJECT:08X}",
       "- Slot = object + 12*index; caller stores the slot pointer in [object+0x60].",
       "- Task handler loads callback from [slot+8] and may invoke it with object base in R0.",
       "- Symbolic tracking includes local memory state for [object+0x60], index scaling and calls receiving slot expressions.","",
       "## Callback slot addresses",""]
for off in CALLBACK_OFFSETS:lines.append(f"- object+0x{off:X} = 0x{OBJECT+off:08X}")
lines += ["","## Scan results",""]
allwrites=[];allaccess=[];allcalls=[];allreads=[]
for i,x in enumerate(ins):
    if not x.id or x.mnemonic.lower()!="movw" or len(x.operands)<2 or x.operands[0].type!=ARM_OP_REG or imm(x)!=(OBJECT&0xffff):continue
    reg=regname(x.operands[0].reg); mt=None
    for y in ins[i+1:i+5]:
        if y.address>x.address+12:break
        if y.id and y.mnemonic.lower()=="movt" and y.operands and y.operands[0].type==ARM_OP_REG and regname(y.operands[0].reg)==reg and imm(y)==0x2001:mt=y;break
    if mt:
        w,a,c,r=scan(mt.address+4,{reg:("const",OBJECT)},x.address);allwrites+=w;allaccess+=a;allcalls+=c;allreads+=r
for start,seed in SEEDS.items():
    w,a,c,r=scan(start,seed,start,MEMORY_SEEDS.get(start));allwrites+=w;allaccess+=a;allcalls+=c;allreads+=r

lines += ["### Callback slot writes",""]
unique={}
for w in allwrites:unique[(w[0],w[3])]=w
for a,m,op,dest,src,origin in sorted(unique.values()):
    lines.append(f"- 0x{a:08X}: {m} {op}; destination {dest}; source {src}; origin 0x{origin:08X}")
if not unique:lines.append("- none found in tracked local traces")
lines += ["","### CFG-resolved callback pointer stores in task handler 0x08043710",""]
known_slot_writes=[
    (0x080437A4,0x00000000,"clear selected slot callback"),
    (0x08043814,0x0803DF0F,"install callback 0x0803DF0E"),
    (0x0804383C,0x08036589,"install callback 0x08036588"),
    (0x08043860,0x0803DE8F,"install callback 0x0803DE8E"),
]
for a,purpose,desc in []: pass
for a,value,desc in known_slot_writes:
    lines.append(f"- 0x{a:08X}: STR [selected_slot+8] = 0x{value:08X}; {desc}")
lines.append("- Selected slot bases are object+0x0/+0xC/+0x18; callback fields are object+0x8/+0x14/+0x20, selected by object+0x64.")
lines += ["","### Callback pointer loads",""]
seen=set()
for a,op,origin in allreads:
    if (a,op) not in seen:seen.add((a,op));lines.append(f"- 0x{a:08X}: LDR {op}; origin 0x{origin:08X}")
if not seen:lines.append("- none found")
lines += ["","### Calls receiving computed slot/callback pointers",""]
seen=set()
for a,target,args,origin in allcalls:
    key=(a,target,args)
    if key in seen:continue
    seen.add(key)
    lines.append(f"- 0x{a:08X} -> "+(f"0x{target&~1:08X}" if target is not None else "indirect callback")+"; R0-R3 = "+", ".join(args)+f"; origin 0x{origin:08X}")
if not seen:lines.append("- none found")
lines += ["","### Object +0x60/+0x64 accesses",""]
seen=set()
for a,m,op,ea,store,origin in allaccess:
    key=(a,ea,store)
    if key in seen:continue
    seen.add(key);lines.append(f"- 0x{a:08X}: {m} {op}; {'WRITE' if store else 'READ'} object+0x{ea-OBJECT:X}; origin 0x{origin:08X}")
if not seen:lines.append("- none found")
lines += ["","## Interpretation limits","",
          "- This is still local symbolic analysis, not a complete interprocedural memory model.",
          "- The local linear scan misses branch-specific stores; the CFG-resolved stores above are taken from the full 0x08043710 disassembly.",
          "- A missing local store does not exclude DMA, aliases or indirect setters.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; stores={len(unique)}; calls={len(seen)}")
