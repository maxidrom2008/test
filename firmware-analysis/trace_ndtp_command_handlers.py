#!/usr/bin/env python3
"""Trace all NDTP modem-command handlers with CFG, static-table and object-pointer dataflow."""
from collections import deque
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-command-handler-trace.md"
OBJECT=0x20014EB8
FIELD=OBJECT+0x5DE
NAMES=0x0805D9EC
HANDLERS=0x0805DADC
COUNT=60
MAX_DEPTH=5
MAX_STEPS=500
WINDOW=0x600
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
by={x.address:x for x in ins if x.id}

def reg(r): return md.reg_name(r).lower()
def read_n(a,n):
    if all(k in mem for k in range(a,a+n)):
        return sum(mem[a+i]<<(8*i) for i in range(n))
    return None
def word(a): return read_n(a,4)
def imm(x):
    return next((o.imm&0xFFFFFFFF for o in x.operands if o.type==ARM_OP_IMM),None)
def width(m):
    m=m.lower()
    if m.startswith("strb"): return 1
    if m.startswith("strh"): return 2
    if m.startswith("strd"): return 8
    if m.startswith("stm"): return 16
    return 4
def is_conditional(m):
    m=m.lower()
    return m.startswith(("cbz","cbnz","beq","bne","bhi","blo","bhs","bls","bgt","blt","bge","ble","bpl","bmi","bvc","bvs","bcs","bcc"))
def successors(x,regs,entry):
    m=x.mnemonic.lower(); nxt=x.address+x.size
    # Calls are explored recursively by walk(); caller CFG must continue at return address.
    if x.group(CS_GRP_CALL): return [nxt]
    if m in ("bx","bx.w") and x.op_str.strip().lower()=="lr": return []
    if m.startswith("pop") and "pc" in x.op_str.lower(): return []
    if m in ("tbb","tbh"):
        if not x.operands or x.operands[0].type!=ARM_OP_MEM:return []
        mo=x.operands[0].mem
        idxname=reg(mo.index) if mo.index else None
        idx=regs.get(idxname) if idxname else None
        bound=regs.get("$bound_"+idxname,15) if idxname else 15
        indexes=[idx] if isinstance(idx,int) else range(min(int(bound),31)+1)
        base=x.address+4
        targets=[]
        for i in indexes:
            if not isinstance(i,int) or i<0 or i>31:continue
            if m=="tbb":
                off=read_n(base+i,1)
            else:
                off=read_n(base+2*i,2)
            if off is None:continue
            target=base+2*off
            if target in by and abs(target-entry)<WINDOW:targets.append(target)
        return sorted(set(targets))
    if m in ("cbz","cbnz"):
        target=imm(x)
        return [target & ~1,nxt] if target is not None else [nxt]
    # Capstone group membership varies for Thumb narrow B/Bcc; use mnemonic too.
    if m.startswith("b") and not m.startswith(("bl","bx")):
        target=imm(x)
        if target is None:return [nxt]
        target &= ~1
        if is_conditional(m):return [target,nxt]
        return [target]
    if x.group(CS_GRP_JUMP):
        target=imm(x)
        if target is None:return []
        return [target & ~1,nxt] if is_conditional(m) else [target & ~1]
    return [nxt]

seen_calls=set(); stores=set(); calls=set(); table_calls=set(); global_stores=set()
WATCHED_GLOBALS={0x20014960:"NDTP selector",0x20017A68:"sentinel-30 flag",0x2001EFD1:"sentinel-31 flag"}
def walk(entry,initial,depth=0,chain=()):
    if depth>MAX_DEPTH or entry not in by:return
    # Stack locals are function-frame scoped; do not leak a caller's SP-relative aliases into a callee.
    initial={k:v for k,v in initial.items() if not (isinstance(k,str) and k.startswith("$stack_"))}
    q=deque([(entry,dict(initial),0)])
    seen=set()
    while q and len(seen)<12000:
        pc,regs,steps=q.popleft()
        if steps>MAX_STEPS or pc not in by:continue
        key=(pc,tuple(sorted((k,v) for k,v in regs.items() if isinstance(v,int) or (isinstance(k,str) and k.startswith("$bound_")))))
        if key in seen:continue
        seen.add(key)
        x=by[pc];m=x.mnemonic.lower();ops=x.operands
        # Stores through any proven alias of the NDTP object.
        if m.startswith(("str","stm")):
            for o in ops:
                if o.type!=ARM_OP_MEM:continue
                base_name=reg(o.mem.base)
                if base_name in ("sp","r13") and m.startswith("str") and len(ops)>1 and ops[0].type==ARM_OP_REG and o.mem.index is None:
                    sv=regs.get(reg(ops[0].reg))
                    if isinstance(sv,int):regs[f"$stack_{o.mem.disp}"]=sv
                    continue
                base=regs.get(base_name)
                idx=regs.get(reg(o.mem.index)) if o.mem.index else 0
                if base is None or (o.mem.index and idx is None):continue
                scale=o.mem.scale if o.mem.scale else 1
                ea=(base+o.mem.disp+(idx*scale if idx is not None else 0))&0xFFFFFFFF
                sz=width(m)
                if ea in WATCHED_GLOBALS:
                    src=reg(ops[0].reg) if ops and ops[0].type==ARM_OP_REG else "?"
                    global_stores.add((x.address,ea,sz,m,x.op_str,src,regs.get(src),chain))
                if OBJECT<=ea<OBJECT+0x1000:
                    hit=ea<=FIELD<ea+sz
                    stores.add((x.address,ea,sz,m,x.op_str,hit,chain))
        # Calls: direct or statically-known indirect callees; preserve callee-saved registers.
        if x.group(CS_GRP_CALL):
            args=tuple(regs.get(f"r{i}") for i in range(4))
            target=imm(x)
            indirect=False
            if target is None and m.startswith("blx") and ops and ops[0].type==ARM_OP_REG:
                target=regs.get(reg(ops[0].reg));indirect=True
            if any(isinstance(v,int) and OBJECT<=v<OBJECT+0x1000 for v in args):
                calls.add((x.address,target,args,chain))
            if isinstance(target,int):
                t=target&~1
                if 0x08000000<=t<0x09000000:
                    ck=(t,args,depth+1,tuple(sorted((k,v) for k,v in regs.items() if isinstance(v,int))))
                    if ck not in seen_calls:
                        seen_calls.add(ck)
                        walk(t,dict(regs),depth+1,chain+(x.address,))
                    if indirect:table_calls.add((x.address,t,args,chain))
            for r in ("r0","r1","r2","r3","r12","lr"):regs.pop(r,None)
        # Track CMP bounds for subsequent TBB/TBH table expansion.
        if m=="cmp" and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_IMM:
            regs["$bound_"+reg(ops[0].reg)]=ops[1].imm&0xFFFFFFFF
        # Track immediate/address operations, register copies and loads from immutable Flash tables.
        if ops and ops[0].type==ARM_OP_REG:
            d=reg(ops[0].reg);val=None
            if m in ("mov","movs") and len(ops)>1:
                if ops[1].type==ARM_OP_REG:val=regs.get(reg(ops[1].reg))
                elif ops[1].type==ARM_OP_IMM:val=ops[1].imm&0xFFFFFFFF
            elif m.startswith("adr") and len(ops)>1 and ops[1].type==ARM_OP_IMM:
                val=ops[1].imm&0xFFFFFFFF
            elif m.startswith("movw") and len(ops)>1 and ops[1].type==ARM_OP_IMM:
                val=ops[1].imm&0xFFFF
            elif m.startswith("movt") and len(ops)>1 and ops[1].type==ARM_OP_IMM:
                old=regs.get(d)
                if isinstance(old,int):val=((ops[1].imm&0xFFFF)<<16)|(old&0xFFFF)
            elif m.startswith(("add","sub")) and len(ops)>=3:
                a=regs.get(reg(ops[1].reg)) if ops[1].type==ARM_OP_REG else None
                b=ops[2].imm if ops[2].type==ARM_OP_IMM else (regs.get(reg(ops[2].reg)) if ops[2].type==ARM_OP_REG else None)
                if isinstance(a,int) and isinstance(b,int):
                    shift=ops[2].shift.value if ops[2].type==ARM_OP_REG and ops[2].shift.type else 0
                    b=(b<<shift)&0xFFFFFFFF
                    val=(a+b if m.startswith("add") else a-b)&0xFFFFFFFF
            elif m.startswith("ldr") and len(ops)>1 and ops[1].type==ARM_OP_MEM:
                mo=ops[1].mem;base_name=reg(mo.base);base=regs.get(base_name)
                ea=None
                if base_name in ("sp","r13") and mo.index is None:
                    val=regs.get(f"$stack_{mo.disp}")
                elif base_name in ("pc","r15"):
                    ea=((x.address+4)&~3)+mo.disp
                elif isinstance(base,int):
                    idx=regs.get(reg(mo.index)) if mo.index else 0
                    if mo.index and not isinstance(idx,int):idx=None
                    ea=(base+mo.disp+(idx*(mo.scale if mo.scale else 1) if isinstance(idx,int) else 0))&0xFFFFFFFF if idx is not None else None
                if ea is not None and 0x08000000<=ea<0x09000000:
                    size=1 if m.startswith("ldrb") else (2 if m.startswith("ldrh") else 4)
                    val=read_n(ea,size)
            if val is not None:regs[d]=val
            elif not m.startswith(("str","stm","cmp","cmn","tst","teq","cbz","cbnz","b","bl","bx","push","pop","it","nop","vstr")):
                regs.pop(d,None)
        for nxt in successors(x,regs,entry):
            if nxt in by and abs(nxt-entry)<WINDOW:
                q.append((nxt,dict(regs),steps+1))

# Parse command response table and analyze all unique handlers with R0=NDTP object.
entries={}
for i in range(COUNT):
    np=word(NAMES+i*4);hp=word(HANDLERS+i*4)
    if not hp:continue
    target=hp&~1;raw=bytearray()
    if np:
        for a in range(np&~1,(np&~1)+64):
            if a not in mem or mem[a]==0:break
            raw.append(mem[a])
    name=raw.decode("ascii",errors="replace")
    entries.setdefault(target,[]).append((i,name,hp))
for target,labels in sorted(entries.items()):
    for index,name,hp in labels:
        # The parser preserves R4/R5/R7-R11 across BLX and calls handlers with R0=R4=NDTP object.
        seed={"r0":OBJECT,"r4":OBJECT,"r5":0x20000078,"r7":0x200140B0,
              "r8":NAMES,"r9":HANDLERS,"r11":index}
        walk(target,seed,0,(target,))
# Callback pointers installed by handler 0x0804B182 and invoked through object+0x5B8/+0x5C0.
walk(0x0804491C,{"r0":OBJECT,"r1":0x200140B0,"r4":OBJECT,"r5":0x20000078,"r7":0x200140B0},0,(0x0804491C,))
walk(0x0804B1FC,{"r0":OBJECT,"r1":0x0804B1FD,"r4":OBJECT,"r5":0x20000078,"r7":0x200140B0},0,(0x0804B1FC,))
walk(0x0804EC40,{"r0":0x200140B0,"r1":0x0804EC41,"r4":0x200140B0,"r5":0x20000078,"r7":0x200140B0},0,(0x0804EC40,))
walk(0x08053AB0,{"r0":OBJECT,"r1":0x08053AB1,"r4":OBJECT,"r5":0x20000078,"r7":0x200140B0},0,(0x08053AB0,))
walk(0x0803DF0E,{"r0":OBJECT,"r1":0x0803DF0F,"r4":OBJECT},0,(0x0803DF0E,))
walk(0x08036588,{"r0":OBJECT,"r1":0x08036589,"r4":OBJECT},0,(0x08036588,))
walk(0x0803DE8E,{"r0":OBJECT,"r1":0x0803DE8F,"r4":OBJECT},0,(0x0803DE8E,))
walk(0x0802C7D4,{"r0":OBJECT,"r4":OBJECT,"r5":0x20000078,"r7":0x200140B0},0,(0x0802C7D4,))
# Include parser itself with its proven object, stream and context registers.
walk(0x0804AFC0,{"r0":OBJECT,"r1":0x20000078,"r4":OBJECT,"r5":0x20000078,
                 "r7":0x200140B0,"r8":NAMES,"r9":HANDLERS},0,(0x0804AFC0,))

lines=["# NDTP modem-command handler object-write trace","",
       f"- Firmware: {HEX.name}",
       f"- NDTP object: 0x{OBJECT:08X}; MSG byte: 0x{FIELD:08X} (+0x5DE)",
       f"- Dispatch table: names 0x{NAMES:08X}, handlers 0x{HANDLERS:08X}, {COUNT} entries.",
       f"- Unique non-null handler targets: {len(entries)}; recursive direct/static-table callee depth: {MAX_DEPTH}.",
       "- CFG follows conditional branches and TBB/TBH entries; static Flash literal/table loads are resolved where indices are known or bounded.",
       "- Mutable-RAM pointers, DMA descriptors and arbitrary indirect aliases remain outside this model.","",
       "## Handler entries",""]
for t,labels in sorted(entries.items()):
    desc=", ".join(f"{i}:{n or '(unnamed)'}" for i,n,_ in labels)
    lines.append(f"- 0x{t:08X}: {desc}")
lines += ["","## Stores through NDTP object/interior-pointer aliases",""]
for a,ea,sz,m,op,hit,chain in sorted(stores):
    mark=" **MSG OVERLAP**" if hit else ""
    path=" -> ".join(f"0x{x:08X}" for x in chain)
    lines.append(f"- 0x{a:08X}: {m} {op}; effective range 0x{ea:08X}..0x{ea+sz-1:08X}; object+0x{ea-OBJECT:X}{mark}; call path {path or '(entry)'}")
if not stores:lines.append("- none")
lines += ["","## Writes overlapping MSG byte +0x5DE",""]
hits=[s for s in stores if s[5]]
for a,ea,sz,m,op,hit,chain in sorted(hits):
    lines.append(f"- 0x{a:08X}: {m} {op}; range 0x{ea:08X}..0x{ea+sz-1:08X}; call path "+" -> ".join(f"0x{x:08X}" for x in chain))
if not hits:lines.append("- No proven object-alias store overlaps MSG in this scan.")
lines += ["","## Stores to selector/event globals from traced handler paths",""]
for a,ea,sz,m,op,src,val,chain in sorted(global_stores):
    path=" -> ".join(f"0x{x:08X}" for x in chain)
    lines.append(f"- 0x{a:08X}: {WATCHED_GLOBALS[ea]} 0x{ea:08X}; {m} {op}; source {src}={val}; path {path or '(entry)'}")
if not global_stores:lines.append("- none")
lines += ["","## Calls receiving NDTP object/interior pointers",""]
for a,t,args,chain in sorted(calls,key=lambda x:x[0]):
    target=f"0x{t&~1:08X}" if isinstance(t,int) else "indirect/unknown"
    path=" -> ".join(f"0x{x:08X}" for x in chain)
    lines.append(f"- 0x{a:08X} -> {target}; args R0-R3={args}; path {path}")
if not calls:lines.append("- none")
lines += ["","## Indirect calls resolved from static Flash tables",""]
for a,t,args,chain in sorted(table_calls,key=lambda x:x[0]):
    lines.append(f"- 0x{a:08X} -> 0x{t:08X}; args R0-R3={args}; path "+" -> ".join(f"0x{x:08X}" for x in chain))
if not table_calls:lines.append("- none")
lines += ["","## Limits","",
          "- CFG path exploration is bounded by step count, address window and call depth; table entries from mutable RAM are not resolved.",
          "- Register values are constants only; dynamic pointer provenance requires runtime data or additional seeds.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; handlers={len(entries)}; object_stores={len(stores)}; msg_hits={len(hits)}; calls={len(calls)}; indirect={len(table_calls)}")
