#!/usr/bin/env python3
"""Trace code references and writes around the 2026 NAVSCR RAM pointer table."""
from pathlib import Path
from collections import defaultdict
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ram-table-xrefs.md"
BASE=0x200000F0
END=BASE+28*4
FLASH_TABLE=0x0805C144
CANDIDATE_PTR_TABLE=0x0805C864
FLASH_TABLE_END=FLASH_TABLE+28*16

ih=IntelHex(str(HEX))
mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
md.detail=True
md.skipdata=True

# Only disassemble contiguous initialized Flash runs, avoiding fake instructions
# across sparse HEX holes.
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

insns=[]
for s,e in runs:
    data=bytes(mem[a] for a in range(s,e))
    insns.extend(md.disasm(data,s))

# Reconstruct MOVW/MOVT address materialization per register in a short
# instruction window. Record direct references into the RAM table region.
events=[]
last_movw={}
for i,ins in enumerate(insns):
    if ins.id == 0:  # Capstone SKIPDATA pseudo-instruction
        continue
    mnem=ins.mnemonic.lower()
    ops=ins.operands
    if mnem.startswith("movw") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_IMM:
        last_movw[ops[0].reg]=(ins.address,ops[1].imm & 0xffff)
        continue
    if mnem.startswith("movt") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_IMM:
        reg=ops[0].reg
        if reg in last_movw and ins.address-last_movw[reg][0]<=32:
            loaddr,lo=last_movw[reg]
            value=((ops[1].imm&0xffff)<<16)|lo
            if BASE-0x100<=value<=END+0x100 or CANDIDATE_PTR_TABLE<=value<CANDIDATE_PTR_TABLE+28*4 or FLASH_TABLE<=value<FLASH_TABLE_END:
                events.append((ins.address,loaddr,ins.address,value,"MOVW/MOVT"))
        continue
    # Memory ops using a register whose recent MOVW/MOVT constructed table addr.
    for op in ops:
        if op.type==ARM_OP_MEM and op.mem.base!=0:
            reg=op.mem.base
            if reg in last_movw and ins.address-last_movw[reg][0]<=32:
                loaddr,lo=last_movw[reg]
                # Resolve only if a MOVT to same register appeared in between.
                for prev in insns[max(0,i-8):i]:
                    if prev.mnemonic.lower().startswith("movt") and prev.operands and prev.operands[0].type==ARM_OP_REG and prev.operands[0].reg==reg:
                        value=((prev.operands[1].imm&0xffff)<<16)|lo
                        effective=value+op.mem.disp
                        if BASE-0x100<=effective<=END+0x100 or CANDIDATE_PTR_TABLE<=effective<CANDIDATE_PTR_TABLE+28*4 or FLASH_TABLE<=effective<FLASH_TABLE_END:
                            events.append((ins.address,loaddr,prev.address,effective,ins.mnemonic+" "+ins.op_str))
                        break

# Also locate literal words which equal a RAM address in the table window.
literal_hits=[]
for a in addrs:
    if a+3 not in mem: continue
    v=mem[a]|mem[a+1]<<8|mem[a+2]<<16|mem[a+3]<<24
    if BASE-0x100<=v<=END+0x100 or CANDIDATE_PTR_TABLE<=v<CANDIDATE_PTR_TABLE+28*4 or FLASH_TABLE<=v<FLASH_TABLE_END:
        literal_hits.append((a,v))

# Search Flash words for exact Thumb function-pointer literals associated with
# the overlapping RAM object. These can reveal indirect callback registration.
func_targets={0x0800185B,0x08001D55,0x08001E2B,0x08001E37,0x08001E43}
func_literal_hits=[]
for a in addrs:
    if a+3 not in mem: continue
    v=mem[a]|mem[a+1]<<8|mem[a+2]<<16|mem[a+3]<<24
    if v in func_targets:
        func_literal_hits.append((a,v))

# Extract the 28 records from the known Flash display table.
records=[]
for i in range(28):
    a=FLASH_TABLE+i*16
    words=[]
    for off in (0,4,8,12):
        if all(x in mem for x in range(a+off,a+off+4)):
            words.append(sum(mem[a+off+j]<<(8*j) for j in range(4)))
        else: words.append(None)
    records.append((i+1,a,words))

lines=[
"# 2026 RAM pointer table: xref scan","",
f"HEX data bytes: {len(mem):,}. Disassembled {len(insns):,} Thumb instructions in {len(runs)} contiguous Flash ranges.",
f"Target RAM array: 0x{BASE:08X}..0x{END-1:08X} (28 x 32-bit entries).","",
"## Code references reconstructed from MOVW/MOVT and memory operands",""
]
if events:
    for at,w,t,v,kind in sorted(set(events)):
        lines.append(f"- insn 0x{at:08X}; address materialization MOVW@0x{w:08X}/MOVT@0x{t:08X}; effective target 0x{v:08X}; {kind}")
else: lines.append("- No matching reference recovered by this conservative scan.")
lines += ["","## Disassembly context for references into the array",""]
for ev in sorted(set(events)):
    at,w,t,v,kind=ev
    if not (BASE <= v < END):
        continue
    idx=next((i for i,x in enumerate(insns) if x.address==at),None)
    if idx is None:
        continue
    lines.append(f"### 0x{at:08X} -> 0x{v:08X} ({kind})")
    for x in insns[max(0,idx-8):min(len(insns),idx+5)]:
        if x.id==0:
            lines.append(f"- 0x{x.address:08X}: <embedded data>")
        else:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

lines += ["","## Flash literals containing exact Thumb callback addresses",""]
if func_literal_hits:
    for a,v in func_literal_hits:
        lines.append(f"- 0x{a:08X}: 0x{v:08X}")
else:
    lines.append("- no exact callback-address literals found in initialized Flash")

lines += ["","## Literal words in Flash pointing into the RAM array",""]
if literal_hits:
    for a,v in literal_hits: lines.append(f"- 0x{a:08X}: 0x{v:08X}")
else: lines.append("- none")
lines += ["","## Flash display table raw pointer fields","",
"Each row is 16 bytes; fields shown are four little-endian 32-bit words. This is a raw structure dump, not an assertion that all fields are valid pointers.","",
"| Index | Record address | +0 | +4 | +8 | +12 |","|---:|---:|---:|---:|---:|---:|"]
for idx,a,w in records:
    lines.append(f"| {idx} | 0x{a:08X} | "+" | ".join("—" if v is None else f"0x{v:08X}" for v in w)+" |")
lines += ["","## Candidate contiguous Flash pointer array at 0x0805C864","",
"This address is tested as a hypothesis only. Every word is checked for a plausible NUL-terminated printable string target; the table is not assumed valid.","",
"| Index | Pointer word | Target | Printable string |","|---:|---:|---:|---|"]
for i in range(28):
    a=CANDIDATE_PTR_TABLE+i*4
    if all(x in mem for x in range(a,a+4)):
        v=sum(mem[a+j]<<(8*j) for j in range(4))
        out=[]; valid=True; terminated=False
        for j in range(80):
            c=mem.get(v+j)
            if c is None: valid=False; break
            if c==0: terminated=True; break
            if 32<=c<=126: out.append(chr(c))
            else: valid=False; break
        if not valid or not out or not terminated: label="(not a printable string)"
        else: label="".join(out)
        lines.append(f"| {i+1} | 0x{a:08X} | 0x{v:08X} | {label.replace('|','/')} |")
    else:
        lines.append(f"| {i+1} | 0x{a:08X} | — | missing bytes |")
lines += ["","## Startup and RAM-object routines: instruction windows",""]
def dump_window(start,end):
    lines.append(f"### 0x{start:08X}..0x{end:08X}")
    for x in insns:
        if start <= x.address < end:
            if x.id==0:
                lines.append(f"- 0x{x.address:08X}: <embedded data>")
            else:
                lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
dump_window(0x080017E0,0x08001920)
dump_window(0x08001C50,0x08001D54)
dump_window(0x08001D20,0x08001E80)
dump_window(0x08001EE0,0x08001F80)
dump_window(0x080033E0,0x08003400)
dump_window(0x08033EC0,0x08033F90)

# Compare the old formatter's exact lookup sequence with the new one.
old_hex=IntelHex(str(ROOT/"ASN_GD32F450_rev95_2025-07-14.hex"))
old_lines=["","## 2025 formatter disassembly (comparison reference)",""]
old_start,old_end=0x08038B20,0x08038C10
old_data=bytes(old_hex[a] for a in range(old_start,old_end))
for x in md.disasm(old_data,old_start):
    old_lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += old_lines


# Resolve direct Thumb BL/BLX-immediate call sites into the two suspect routines.
suspects={0x0800185A,0x08001D54,0x08001E2A,0x0800185B,0x08001D55,0x08001E2B}
lines += ["","## Direct calls into exact routine entries (Thumb bit masked)",""]
call_hits=[]
for x in insns:
    if x.id==0:
        continue
    if x.mnemonic.lower().startswith(("bl","blx")):
        for op in x.operands:
            if op.type==ARM_OP_IMM and (op.imm & ~1) in suspects:
                call_hits.append((x.address,op.imm))
for at,to in call_hits:
    lines.append(f"- 0x{at:08X} calls 0x{to:08X}")
if not call_hits:
    lines.append("- no direct BL/BLX-immediate calls to these exact entries; indirect calls and alternate entry points still need review")

lines += ["","## Caller context and callback registration conditions","",
          "The only direct call found to 0x08001D54 is at 0x08001F1C. At that call site, the state byte loaded at 0x08001F10 is compared with 3 at 0x08001F04; the call occurs only on the equal-to-3 branch. The dispatcher at 0x08001D54 has explicit setup branches for argument values 0, 1, and 2, but not 3. Therefore the stores at 0x08001D7C/0x08001DB2/0x08001DFE are not executed on this one proven call path. Other indirect callers have not been ruled out.", "",

          "The registration dispatcher begins at 0x08001D54; 0x08001D60 is an instruction inside it. The function-pointer values written in its branches point to Thumb routines around 0x08001E2A, 0x08001E36, and 0x08001E42.",""]
for x in insns:
    if x.id==0 or not x.mnemonic.lower().startswith(("bl","blx")):
        continue
    for op in x.operands:
        if op.type==ARM_OP_IMM and (op.imm & ~1) in {0x08001D54,0x0800185A,0x08001E2A,0x08001E36,0x08001E42}:
            lines.append(f"- call at 0x{x.address:08X} -> 0x{op.imm:08X}")

lines += ["","## Important limits","",
"- This scan does not infer initial RAM contents from the HEX image.",
"- A MOVW/MOVT hit identifies a code reference, not necessarily a write. Inspect the instruction and control flow before classifying it.",
"- If the array is filled by a generic memcpy/startup copy table, the source/destination pair may be indirect and require tracing the copy routine.",
"- No firmware bytes are modified by this report."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; {len(events)} code reference events; {len(literal_hits)} literal hits.")
