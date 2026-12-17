#!/usr/bin/env python3
"""One-pass cross-version MSG/bin/NDTP/modem audit; static only."""
from pathlib import Path
import re
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT=Path("firmware-analysis")
OLD=ROOT/"ASN_GD32F450_rev95_2025-07-14.hex"
NEW=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"end-to-end-audit.md"
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True

def load(path):
    ih=IntelHex(str(path))
    mem={a:ih[a] for a in ih.addresses()}
    addrs=sorted(a for a in mem if 0x08000000<=a<0x09000000)
    spans=[]
    if addrs:
        s=p=addrs[0]
        for a in addrs[1:]:
            if a!=p+1:
                if p-s>=8: spans.append((s,p+1))
                s=a
            p=a
        if p-s>=8: spans.append((s,p+1))
    ins=[]
    for s,e in spans:
        ins.extend(md.disasm(bytes(mem[a] for a in range(s,e)),s))
    ins.sort(key=lambda x:x.address)
    return mem,spans,ins

def direct_refs(ins, target):
    out=[]
    for x in ins:
        if not x.id or not (x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP)): continue
        for op in x.operands:
            if op.type==ARM_OP_IMM and (op.imm&~1)==(target&~1):
                out.append(x)
                break
    return out

def raw_word_hits(mem, value):
    needle=(value&0xffffffff).to_bytes(4,"little")
    addrs=sorted(a for a in mem if 0x08000000<=a<0x09000000)
    out=[]
    if not addrs:return out
    s=p=addrs[0]; chunks=[]
    for a in addrs[1:]:
        if a!=p+1:
            if p-s>=3:
                b=bytes(mem[z] for z in range(s,p+1))
                q=0
                while True:
                    q=b.find(needle,q)
                    if q<0:break
                    out.append(s+q);q+=1
            s=a
        p=a
    if p-s>=3:
        b=bytes(mem[z] for z in range(s,p+1));q=0
        while True:
            q=b.find(needle,q)
            if q<0:break
            out.append(s+q);q+=1
    return out

def window(lines, ins, at, before=12, after=12):
    idx=next((i for i,x in enumerate(ins) if x.address==at),None)
    if idx is None:
        lines.append(f"- 0x{at:08X}: no decoded instruction")
        return
    for x in ins[max(0,idx-before):min(len(ins),idx+after+1)]:
        lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

def mem_hits(ins, offsets):
    out=[]
    for x in ins:
        if not x.id:continue
        for op in x.operands:
            if op.type==ARM_OP_MEM and op.mem.disp in offsets:
                out.append(x);break
    return out

old_mem,old_spans,old=load(OLD)
new_mem,new_spans,new=load(NEW)
L=[
"# One-pass end-to-end MSG / bin / NDTP / modem audit","",
f"- Old image: {OLD.name}; decoded {len(old):,} Thumb instructions in {len(old_spans)} Flash spans.",
f"- New image: {NEW.name}; decoded {len(new):,} Thumb instructions in {len(new_spans)} Flash spans.",
"- Method: full Flash Thumb decode with holes kept separate; direct xrefs, raw function-pointer words, structure-offset operands and focused code windows.",
"- This is static firmware analysis. It cannot establish current RAM values, actual branch execution, UART completion or server receipt.","",
"## A. Old 2025 image: bin initializer and caller provenance","",
"### Candidate initializer at 0x0804F1F6",
]
window(L,old,0x0804F1F6,4,22)
for target,label in ((0x0804F1F6,"even function address"),(0x0804F1F7,"Thumb function pointer")):
    refs=direct_refs(old,target)
    L.append(f"- Direct BL/B.W references to {label} 0x{target:08X}: "+(", ".join(f"0x{x.address:08X}" for x in refs) if refs else "none decoded"))
    hits=raw_word_hits(old_mem,target)
    L.append(f"- Raw Flash words equal to {label}: "+(", ".join(f"0x{x:08X}" for x in hits) if hits else "none"))
L += ["","### Old +0x1E0 MSG-field candidates",""]
for x in mem_hits(old,{0x1E0}):
    L.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
L += ["","### Candidate writer 0x08042250 and possible object base",""]
window(L,old,0x08042250,24,10)
L.append("")
# Materialize the hypothesized legacy object base only when a MOVW/MOVT pair exists.
base=0x20004EB8
pairs=[]
for i,x in enumerate(old):
    if not x.id or not x.mnemonic.lower().startswith("movw") or not x.operands or x.operands[0].type!=ARM_OP_REG:continue
    reg=x.operands[0].reg
    if not any(o.type==ARM_OP_IMM and (o.imm&0xffff)==(base&0xffff) for o in x.operands[1:]):continue
    for y in old[i+1:i+5]:
        if y.address>x.address+12:break
        if y.id and y.mnemonic.lower().startswith("movt") and y.operands and y.operands[0].type==ARM_OP_REG and y.operands[0].reg==reg and any(o.type==ARM_OP_IMM and (o.imm&0xffff)==(base>>16) for o in y.operands[1:]):
            pairs.append((x,y));break
L.append(f"- Candidate legacy NDTP base 0x{base:08X} MOVW/MOVT materializations: {len(pairs)}")
for x,y in pairs:
    L.append(f"  - 0x{x.address:08X} {x.mnemonic} {x.op_str}; 0x{y.address:08X} {y.mnemonic} {y.op_str}")
for target,label in ((0x08038B4C,"old formatter"),(0x08046E50,"old builder candidate")):
    refs=direct_refs(old,target)
    L.append(f"- Direct calls to {label} 0x{target:08X}: "+(", ".join(f"0x{x.address:08X}" for x in refs) if refs else "none decoded"))
    for x in refs[:8]:
        L.append(f"  - caller context around 0x{x.address:08X}:")
        window(L,old,x.address,8,6)
L += ["","### Old bin-mode checks and task paths",""]
for at in (0x08024454,0x080256DC,0x080372D8,0x08037F94,0x08038370,0x08042250):
    L.append(f"#### Window at 0x{at:08X}")
    window(L,old,at,5,9)
    L.append("")

L += ["## B. New 2026 image: MSG writer, builder and CIPSEND descriptor",""]
for at,label,bef,aft in (
    (0x0803F04C,"MSG byte writer",12,8),
    (0x08034004,"NDTP builder entry",4,42),
    (0x08043710,"NDTP task handler / bin gate",4,76),
    (0x0804E2F0,"NDTP owner calling task handler",22,32),
    (0x0804E800,"AT command dispatcher",4,46),
    (0x0804B14A,"NDTP modem callback length bookkeeping",10,18),
):
    L.append(f"### {label}: 0x{at:08X}")
    window(L,new,at,bef,aft);L.append("")
L += ["### All decoded references to send-descriptor offsets +0x1A4/+0x1A8/+0x1AC",""]
for x in mem_hits(new,{0x1A4,0x1A8,0x1AC}):
    L.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
L += ["","### Direct callers of modem command dispatcher 0x0804E800",""]
refs=direct_refs(new,0x0804E800)
for x in refs:
    L.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
if not refs:L.append("- none decoded")
L += ["","### Modem protocol strings found in Flash",""]
patterns=(b"AT+CIPSEND",b"SEND OK",b"SEND FAIL",b"ERROR",b"busy",b"ready",b"+IPD",b">")
for pat in patterns:
    hits=[]
    # Search only within contiguous Flash ranges.
    for s,e in new_spans:
        raw=bytes(new_mem[a] for a in range(s,e))
        q=0
        while True:
            q=raw.find(pat,q)
            if q<0:break
            hits.append(s+q);q+=1
    L.append(f"- {pat!r}: "+(", ".join(f"0x{x:08X}" for x in hits[:20]) if hits else "not found"))
L += ["","## C. Static conclusions and open boundary","",
"- 2026 MSG byte is object+0x5DE = 0x20015496; its decoded direct store is 0x0803F04C, and the task handler's builder branch is guarded by bin==2.",
"- At 0x0804E2FC the owner reads the prepared record length from object+0x1B8; at 0x0804E300 it forms payload pointer object+0x1BA; at 0x0804E308 it stores pointer/length into object+0x1A4/+0x1A8; at 0x0804E320 it reloads length and at 0x0804E330 it issues AT+CIPSEND.",
"- This proves the NDTP record's pointer and length are registered in the same object's send descriptor and that the CIPSEND command is prepared. It does not by itself prove the later modem prompt handler dereferences +0x1A4 and writes those bytes to UART; that is the remaining static transport boundary.",
"- Legacy +0x1E0 accesses and old initializer 0x0804F1F6 are listed above without assuming they belong to the same NDTP object until register/base provenance and caller evidence establish it.",
"- No HEX input is modified; the separate fixed image remains a distinct generated output.",""]
OUT.write_text("\n".join(L),encoding="utf-8")
print(f"Wrote {OUT}; old +0x1E0 hits={len(mem_hits(old,{0x1E0}))}; old init direct refs={len(direct_refs(old,0x0804F1F6))}; legacy base pairs={len(pairs)}; new descriptor hits={len(mem_hits(new,{0x1A4,0x1A8,0x1AC}))}; CIPSEND dispatcher calls={len(refs)}")
