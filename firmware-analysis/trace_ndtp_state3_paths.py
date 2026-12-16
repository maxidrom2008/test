#!/usr/bin/env python3
"""Trace NDTP state-3 helper callers and the task/event configuration gates."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_OP_MEM, ARM_REG_PC

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-state3-paths.md"
ih=IntelHex(str(HEX))
mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
addrs=sorted(a for a in mem if 0x08000000<=a<0x09000000)
runs=[]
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

GLOBALS={
 "NDTP +0x5BA state byte":0x20015472,
 "NDTP message selector":0x20014960,
 "pending event flag":0x20000168,
 "mode/config byte A":0x2001409C,
 "mode/config byte B":0x2001409D,
 "task callback enable slot 8":0x20014020,
 "task callback enable slot 9":0x20014021,
 "task callback period":0x20014025,
 "sentinel receive flag":0x20017A68,\n "RTC update pending flag":0x2001E274,\n "selector source":0x20002C51,
}
FUNCTIONS={
 0x0802C876:"pending-state callback candidate",
 0x0802C7D4:"selector/sentinel-30 handler",
 0x0802C8CC:"EFD1 event callback",
 0x08053654:"pending-zero event handler",
 0x0805368E:"pending-14 event handler",
 0x08053676:"pending-15 event handler",
 0x08054236:"NDTP state-3 setter",
 0x0802D5B4:"persistent mode initializer",\n 0x0802D5C0:"mode/config byte writer",\n 0x0803EA34:"main-loop NDTP state gate and selector producer",\n 0x08035A72:"RTC event gate",\n 0x0803EBF0:"MSG event routine",\n 0x0803F04C:"MSG field writer",\n 0x08058700:"main-loop dispatcher",\n 0x08053224:"selector-source copy callback",
 0x08031780:"task-record initializer",
 0x08031860:"task scheduler",
}
PTRS={0x0802C7D5,0x0802C877,0x0802C8CD,0x0803EA35,0x08035A73,0x0803EBF1,0x08053225,0x08053655,0x08053677,0x0805368F,0x08054237}

def word(a):
    if all(a+i in mem for i in range(4)):
        return sum(mem[a+i]<<(8*i) for i in range(4))
    return None

def reg_write(x,regs):
    ops=x.operands
    if not ops or ops[0].type!=ARM_OP_REG:return
    d=ops[0].reg; m=x.mnemonic.lower()
    if len(ops)>=2 and ops[1].type==ARM_OP_IMM:
        v=ops[1].imm&0xFFFFFFFF
        if m=="movw":regs[d]=v&0xffff; return
        if m=="movt" and d in regs:regs[d]=((v&0xffff)<<16)|(regs[d]&0xffff); return
        if m in ("mov","movs","adr"):regs[d]=v; return
    if len(ops)>=2 and ops[1].type==ARM_OP_REG:
        src=ops[1].reg
        if m in ("mov","movs") and src in regs:regs[d]=regs[src]; return
        if m.startswith(("add","sub")) and src in regs and len(ops)>=3:
            rhs=None
            if ops[2].type==ARM_OP_IMM:rhs=ops[2].imm
            elif ops[2].type==ARM_OP_REG and ops[2].reg in regs:
                rhs=regs[ops[2].reg]
                if ops[2].shift.type:rhs=(rhs<<ops[2].shift.value)&0xffffffff
            if rhs is not None:
                regs[d]=(regs[src]+(rhs if m.startswith("add") else -rhs))&0xffffffff; return
    if len(ops)>=2 and ops[1].type==ARM_OP_MEM and m.startswith("ldr") and ops[1].mem.base==ARM_REG_PC:
        lit=((x.address+4)&~3)+ops[1].mem.disp
        v=word(lit)
        if v is not None:regs[d]=v; return
    regs.pop(d,None)

lines=["# NDTP state-3 helper and callback provenance","",
 f"- Firmware: {HEX.name}",
 f"- Decoded Thumb instructions: {len(ins):,}; Flash ranges: {len(runs)}.",
 "- Static analysis only; conditional paths and runtime ordering are not inferred.",
 "- No firmware bytes are modified.","",
 "## Direct branches/calls to candidate functions",""]
refs=[]
for x in ins:
    if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)):continue
    for o in x.operands:
        if o.type==ARM_OP_IMM:
            d=o.imm&~1
            if d in FUNCTIONS:refs.append((x.address,d,x.mnemonic,x.op_str))
for a,d,m,o in refs:lines.append(f"- 0x{a:08X} -> 0x{d:08X} ({FUNCTIONS[d]}): {m} {o}")
if not refs:lines.append("- none")

lines += ["","## Exact Thumb pointer words in initialized Flash",""]
for p in sorted(PTRS):
    hits=[]
    for a in addrs:
        if word(a)==p:hits.append(a)
    lines.append(f"- 0x{p:08X}: "+(", ".join(f"0x{x:08X}" for x in hits) if hits else "no raw occurrence"))

lines += ["","## MOVW/MOVT materialization of candidate code addresses",""]
low={}; mat=[]
for x in ins:
    if not x.id:continue
    ops=x.operands;m=x.mnemonic.lower()
    if m.startswith("movw") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_IMM:
        low[ops[0].reg]=ops[1].imm&0xffff
    elif m.startswith("movt") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_IMM:
        v=(low.get(ops[0].reg,0)|((ops[1].imm&0xffff)<<16))&0xffffffff
        if (v&~1) in FUNCTIONS or v in PTRS:mat.append((x.address,v))
        low.pop(ops[0].reg,None)
    elif m.startswith("ldr") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM and ops[1].mem.base==ARM_REG_PC:
        lit=((x.address+4)&~3)+ops[1].mem.disp;v=word(lit)
        if v is not None and ((v&~1) in FUNCTIONS or v in PTRS):mat.append((x.address,v))
for a,v in mat:lines.append(f"- 0x{a:08X}: 0x{v:08X}")
if not mat:lines.append("- none")

lines += ["","## Constant-proven reads/writes of state and configuration globals",""]
events={k:[] for k in GLOBALS}
regs={};prev=None
for x in ins:
    if not x.id:
        regs.clear();prev=None;continue
    if prev is not None and x.address!=prev:regs.clear()
    prev=x.address+x.size
    m=x.mnemonic.lower()
    for o in x.operands:
        if o.type!=ARM_OP_MEM or o.mem.base not in regs:continue
        base=regs[o.mem.base]
        idx=regs.get(o.mem.index,0) if o.mem.index else 0
        if o.mem.index and o.mem.index not in regs:continue
        ea=(base+o.mem.disp+idx*(o.mem.scale or 1))&0xffffffff
        for name,target in GLOBALS.items():
            if ea==target:
                kind="WRITE" if m.startswith(("str","stm")) else "READ" if m.startswith("ldr") else "ACCESS"
                events[name].append((x.address,kind,x.mnemonic,x.op_str))
    reg_write(x,regs)
for name,target in GLOBALS.items():
    rows=events[name]
    lines += [f"### {name} — 0x{target:08X}"]
    if rows:
        for a,k,m,o in rows:lines.append(f"- 0x{a:08X} {k}: {m} {o}")
    else:lines.append("- no constant-proven access found")
    lines.append("")

lines += ["## Focused disassembly windows",""]
windows=[
 (0x0802C7D4,0x0802C8D0,"sentinel handler and pending-state callback"),
 (0x0802D5C0,0x0802D670,"mode/config byte writer and related predicates"),
 (0x08031780,0x08031930,"task table initialization and scheduler"),
 (0x08042EF0,0x08042F60,"configuration validation"),
 (0x0804502A,0x08045060,"configuration update routine"),
 (0x08053654,0x080536A8,"pending-event handlers"),
 (0x08054230,0x08054250,"NDTP state-3 setter"),
 (0x08053714,0x0805374E,"descriptor callback registration by mode"),\n (0x0803EA34,0x0803EB8C,"main-loop NDTP state gate and selector producer"),\n (0x08035A72,0x08035A94,"RTC event gate and MSG routine entry"),\n (0x0803EBF0,0x0803F0D8,"MSG event routine, selector guards and writer"),\n (0x08058700,0x08058794,"main-loop call order"),\n (0x08053224,0x08053244,"selector source copied into NDTP selector"),\n (0x0802D5B4,0x0802D61C,"persistent config to mode bytes"),
]
for lo,hi,label in windows:
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    for x in ins:
        if lo<=x.address<hi and x.id:lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines.append("")
lines += ["## Interpretation limits","",
 "- The raw pointer scan does not identify the owning data structure or prove that a table is consumed.",
 "- Constant-proven global XREFs do not follow arbitrary pointers, generic copies, or runtime table population.",
 "- A helper's static write is not evidence that its call path executes on a device.",
]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; direct refs={len(refs)}; global accesses={sum(map(len,events.values()))}.")
