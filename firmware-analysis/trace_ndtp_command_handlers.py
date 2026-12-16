#!/usr/bin/env python3
"""Trace all NDTP modem-command handlers with object-pointer dataflow."""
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
def word(a):
    if all(k in mem for k in range(a,a+4)):
        return sum(mem[a+i]<<(8*i) for i in range(4))
    return None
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
def successors(x):
    m=x.mnemonic.lower(); nxt=x.address+x.size
    if m in ("bx","bx.w") and x.op_str.strip()=="lr": return []
    if m.startswith("pop") and "pc" in x.op_str: return []
    if m in ("tbb","tbh"): return []
    if x.group(CS_GRP_JUMP):
        target=imm(x)
        if target is None: return []
        target &= ~1
        if is_conditional(m): return [target,nxt]
        return [target]
    return [nxt]

seen_calls=set()
stores=set()
calls=set()
def walk(entry, initial, depth=0, chain=()):
    if depth>3 or entry not in by: return
    q=deque([(entry,dict(initial),0)])
    seen=set()
    while q and len(seen)<3500:
        pc,regs,steps=q.popleft()
        if steps>260 or pc not in by: continue
        key=(pc,tuple(sorted(regs.items())))
        if key in seen: continue
        seen.add(key)
        x=by[pc]; m=x.mnemonic.lower(); ops=x.operands
        # Stores through any proven alias of the NDTP object.
        if m.startswith(("str","stm")):
            for o in ops:
                if o.type!=ARM_OP_MEM: continue
                base=regs.get(reg(o.mem.base))
                idx=regs.get(reg(o.mem.index)) if o.mem.index else 0
                if base is None or (o.mem.index and idx is None): continue
                scale=o.mem.scale if o.mem.scale else 1
                ea=(base+o.mem.disp+(idx*scale if idx is not None else 0))&0xFFFFFFFF
                if OBJECT<=ea<OBJECT+0x1000:
                    sz=width(m)
                    hit=ea<=FIELD<ea+sz
                    stores.add((x.address,ea,sz,m,x.op_str,hit,chain))
        # Calls: recursively inspect direct or statically-known indirect callees.
        if x.group(CS_GRP_CALL):
            args=tuple(regs.get(f"r{i}") for i in range(4))
            target=imm(x)
            if target is None and m.startswith("blx") and ops and ops[0].type==ARM_OP_REG:
                target=regs.get(reg(ops[0].reg))
            if any(isinstance(v,int) and OBJECT<=v<OBJECT+0x1000 for v in args):
                calls.add((x.address,target,args,chain))
            if isinstance(target,int):
                t=target&~1
                if 0x08000000<=t<0x09000000:
                    ck=(t,args,depth+1)
                    if ck not in seen_calls:
                        seen_calls.add(ck)
                        walk(t,{f"r{i}":v for i,v in enumerate(args) if isinstance(v,int)},depth+1,chain+(x.address,))
            # AAPCS caller-saved registers are clobbered after return.
            for r in ("r0","r1","r2","r3","r12","lr"): regs.pop(r,None)
        # Track immediate/address operations and register copies.
        if ops and ops[0].type==ARM_OP_REG:
            d=reg(ops[0].reg); val=None
            if m=="mov" and len(ops)>1:
                if ops[1].type==ARM_OP_REG: val=regs.get(reg(ops[1].reg))
                elif ops[1].type==ARM_OP_IMM: val=ops[1].imm&0xFFFFFFFF
            elif m.startswith("movw") and len(ops)>1 and ops[1].type==ARM_OP_IMM:
                val=ops[1].imm&0xFFFF
            elif m.startswith("movt") and len(ops)>1 and ops[1].type==ARM_OP_IMM:
                old=regs.get(d)
                if old is not None: val=((ops[1].imm&0xFFFF)<<16)|(old&0xFFFF)
            elif m.startswith(("add","sub")) and len(ops)>=3:
                a=regs.get(reg(ops[1].reg)) if ops[1].type==ARM_OP_REG else None
                b=None
                if ops[2].type==ARM_OP_IMM: b=ops[2].imm
                elif ops[2].type==ARM_OP_REG: b=regs.get(reg(ops[2].reg))
                if a is not None and b is not None:
                    shift=ops[2].shift.value if ops[2].type==ARM_OP_REG and ops[2].shift.type else 0
                    b=(b<<shift)&0xFFFFFFFF
                    val=(a+b if m.startswith("add") else a-b)&0xFFFFFFFF
            elif m.startswith("ldr") and len(ops)>1 and ops[1].type==ARM_OP_MEM and reg(ops[1].mem.base) in ("pc","r15"):
                lit=((x.address+4)&~3)+ops[1].mem.disp
                val=word(lit)
            # Other writes to a destination register invalidate its value.
            if val is not None: regs[d]=val
            elif not (m.startswith(("str","stm","cmp","cmn","tst","teq","cbz","cbnz","b","bl","bx","push","pop","it","nop","vstr"))):
                regs.pop(d,None)
        for nxt in successors(x):
            if nxt in by and abs(nxt-entry)<0x500:
                q.append((nxt,dict(regs),steps+1))

# Read command dispatch table and analyze every unique non-null handler.
entries={}
for i in range(COUNT):
    np=word(NAMES+i*4); hp=word(HANDLERS+i*4)
    if not hp: continue
    target=hp&~1
    raw=bytearray()
    if np:
        for a in range(np&~1,(np&~1)+64):
            if a not in mem or mem[a]==0: break
            raw.append(mem[a])
    name=raw.decode("ascii",errors="replace")
    entries.setdefault(target,[]).append((i,name,hp))
for target,labels in sorted(entries.items()):
    walk(target,{"r0":OBJECT},0,(target,))

lines=["# NDTP modem-command handler object-write trace","",
       f"- Firmware: {HEX.name}",
       f"- NDTP object: 0x{OBJECT:08X}; MSG byte: 0x{FIELD:08X} (+0x5DE)",
       f"- Dispatch table: names 0x{NAMES:08X}, handlers 0x{HANDLERS:08X}, {COUNT} entries.",
       f"- Unique non-null handler targets: {len(entries)}; recursive direct-callee depth: 3.",
       "- Static CFG/dataflow scan; no runtime memory or HEX modification assumed.","",
       "## Handler entries",""]
for t,labels in sorted(entries.items()):
    desc=", ".join(f"{i}:{n or '(unnamed)'}" for i,n,_ in labels)
    lines.append(f"- 0x{t:08X}: {desc}")
lines += ["","## Stores through NDTP object/interior-pointer aliases",""]
for a,ea,sz,m,op,hit,chain in sorted(stores):
    mark=" **MSG OVERLAP**" if hit else ""
    path=" -> ".join(f"0x{x:08X}" for x in chain)
    lines.append(f"- 0x{a:08X}: {m} {op}; effective range 0x{ea:08X}..0x{ea+sz-1:08X}; object+0x{ea-OBJECT:X}{mark}; call path {path or '(entry)'}")
if not stores: lines.append("- none")
lines += ["","## Writes overlapping MSG byte +0x5DE",""]
hits=[s for s in stores if s[5]]
for a,ea,sz,m,op,hit,chain in sorted(hits):
    lines.append(f"- 0x{a:08X}: {m} {op}; range 0x{ea:08X}..0x{ea+sz-1:08X}; call path "+" -> ".join(f"0x{x:08X}" for x in chain))
if not hits: lines.append("- No proven object-alias store overlaps MSG in this scan.")
lines += ["","## Calls receiving NDTP object/interior pointers",""]
for a,t,args,chain in sorted(calls,key=lambda x:x[0]):
    target=f"0x{t&~1:08X}" if isinstance(t,int) else "indirect/unknown"
    path=" -> ".join(f"0x{x:08X}" for x in chain)
    lines.append(f"- 0x{a:08X} -> {target}; args R0-R3={args}; path {path}")
if not calls: lines.append("- none")
lines += ["","## Limits","",
          "- This pass follows direct calls and statically-known BLX targets, and tracks constant object aliases through MOV/ADD/SUB within CFG paths.",
          "- It does not infer pointer values loaded from mutable RAM, DMA descriptors, or arbitrary computed table indices.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; handlers={len(entries)}; object_stores={len(stores)}; msg_hits={len(hits)}; calls={len(calls)}")
