#!/usr/bin/env python3
"""Inspect candidate callees that receive the verified NDTP object pointer."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_CC_AL, ARM_CC_INVALID
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-candidate-callees.md"
TARGETS=(0x08020630,0x08020CE2,0x08020FF8,0x08020F0A,0x08020F4E,0x0802C56A,0x0802D160,0x0802E6E0,0x0802E6EC,0x080337A2,0x080337DE,0x08020D78,0x08020604,0x08033F70,0x08033EF8,0x080332B0,0x080510CC,0x0804B36C,0x08040DE8,0x08041678,0x08044FBA,0x08044FAA,0x08047238,0x08048D08,0x08048D1E,0x0804AFC0,0x0804AF90,0x0804AC34,0x0804AEFC,0x0804AF54,0x0804AF72,0x0804B400,0x0803DEC8,0x0803DF0E,0x08036588,0x0803DE8E,0x0804E800,0x0804F454,0x0804664A,0x08051CD0,0x0804D200,0x0804D27E,0x0804D426,0x0804D472,0x0804D4AC,0x0804D4F2,0x0804D524,0x0804D562,0x0804D57E,0x0804D5A2,0x0804D5DA,0x0804D5FE,0x0804D61A,0x0804D650,0x0804D678,0x0804D692,0x0804D6B8,0x0804D6DA,0x0804D6FE,0x0804D70A,0x0804D730,0x0804D75A,0x0804F492,0x0804F610,0x0804F778,0x0804F7E2,0x0804F7CE,0x0804AFB4,0x0804B374,0x0804CBA4,0x0804B182,0x0804B1FC,0x0802C7D4,0x0803EBF0,0x08035A72,0x0802C8CC,0x0803BF06,0x0804B8F4,0x080317FA,0x08031830,0x0802C80E,0x0802C83A,0x08058E98,0x0804C51C,0x0804C55A,0x08052350,0x08041EB0,0x08042864,0x08044E24,0x080454C8,0x0804F90E,0x0804E2F0,0x0804E2C2,0x08043710,0x0804B08C,0x0804EC40,0x08053A88,0x0804E714,0x08034004,0x0803DF0E,0x08036588,0x0803DE8E,0x0804491C,0x0804B1FC,0x08053810,0x0804BC86,0x0804A07C,0x0804ACAe,0x080536D4,0x080536FA,0x08053AB0,0x08048D08,0x08048D1E,0x0802E6E0,0x0802E6EC,0x0802D160,0x08042744,0x0804B3D6,0x0805020E,0x0805028A,0x0803EBF0,0x08054236,0x0804B284,0x0804B2CE,0x0804B334,0x0804ACAE,0x08032614,0x08032FD0,0x08033010,0x08033044,0x08042738,0x08043970,0x0805371E,0x08053730,0x08053732,0x08053740,0x080537E6,0x080537F2,0x080537F6,0x080537FA,0x0802C88C,0x0802C89E)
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

def imm(x):
    return next((o.imm&0xFFFFFFFF for o in x.operands if o.type==ARM_OP_IMM),None)
def is_return(x):
    m=x.mnemonic.lower()
    return (m=="bx" and x.op_str.strip().lower()=="lr") or (m.startswith("pop") and "pc" in x.op_str.lower() and x.cc in (ARM_CC_AL, ARM_CC_INVALID)) or (m=="mov" and x.op_str.strip().lower()=="pc, lr")

lines=["# NDTP candidate callee inspection","",
       f"- Firmware: {HEX.name}",
       "- Candidate callees are selected from the corrected object-pointer scan for 0x20014EB8.",
       "- Function bodies below are linear windows bounded by a decoded return or 0x240-byte limit; branch paths still need CFG review.",
       "- The purpose is to identify likely setter/copy routines and their actual field accesses, not to assume every call candidate is reachable.",""]
for target in TARGETS:
    lines += [f"## Callee 0x{target:08X}",""]
    callers=[]
    for x in ins:
        if not x.id or not x.group(CS_GRP_CALL): continue
        v=imm(x)
        if v is not None and (v&~1)==target: callers.append(x)
    lines.append("### Direct callers")
    if callers:
        for x in callers:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
            for y in ins:
                if x.address-0x10<=y.address<=x.address+4 and y.id:
                    lines.append(f"  - 0x{y.address:08X}: {y.mnemonic} {y.op_str}")
    else: lines.append("- no direct BL/BLX caller found")
    lines += ["","### Callee entry and linear body"]
    start=byaddr.get(target)
    if start is None:
        lines.append("- target did not decode")
        continue
    body=[]; active=False
    for x in ins:
        if x.address<target: continue
        if x.address>target+0x240: break
        if not x.id: 
            if active: break
            continue
        if not active:
            if x.address!=target: continue
            active=True
        body.append(x)
        if len(body)>=160 or (len(body)>1 and is_return(x)): break
    for x in body:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    lines += ["","### Memory operands near the NDTP MSG region / large structure offsets"]
    found=[]
    for x in body:
        for o in x.operands:
            if o.type==ARM_OP_MEM and (0x5D0<=o.mem.disp<=0x5F0 or o.mem.disp>=0x500):
                found.append(x); break
    if found:
        for x in found: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
    else: lines.append("- no large-offset memory operand in this linear body window")
    calls=[]
    for x in body:
        if x.id and x.group(CS_GRP_CALL):
            v=imm(x); calls.append((x.address,v))
    lines += ["","### Calls made by this callee"]
    if calls:
        for a,v in calls: lines.append(f"- 0x{a:08X} -> "+(f"0x{v&~1:08X}" if v is not None else "indirect"))
    else: lines.append("- none in the decoded window")
    lines.append("")

lines += ["## Interpretation limits","",
          "- A function may branch around the linear body window; use CFG before declaring a path unreachable.",
          "- Generic copy/setter routines may receive destination pointers through descriptors or stack arguments not covered by the caller scan.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; targets={len(TARGETS)}")
