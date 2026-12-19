#!/usr/bin/env python3
"""Decode scalar thresholds selected by NDTP selector byte; trace all table readers."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CsError, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-selector-dispatch-table.md"
TABLE=0x0805D034
BASE=0x20013C78
SELECTOR=BASE+0x1F7
ih=IntelHex(str(HEX))
def read(a,n): return bytes(ih[x] for x in range(a,a+n))
def word(a): return int.from_bytes(read(a,4),"little")
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
flash=sorted(a for a in ih.addresses() if 0x08000000<=a<0x09000000)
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
for lo,hi in runs: ins.extend(md.disasm(read(lo,hi-lo),lo))
ins.sort(key=lambda x:x.address)
def fmt(x): return f"0x{x.address:08X}: {x.mnemonic} {x.op_str}"
def ops(x):
 try:return x.operands
 except CsError:return ()
def regname(r): return md.reg_name(r) if r else ""
def imm(x):
 return next((o.imm for o in ops(x) if o.type==ARM_OP_IMM),None)
# Resolve nearby MOVW/MOVT constant pairs and indexed table loads.
refs=[]
for i,x in enumerate(ins):
 if not x.id or x.mnemonic.lower() not in ("ldr","ldr.w","ldrb","ldrb.w","ldrh","ldrh.w"): continue
 memop=next((o for o in ops(x) if o.type==ARM_OP_MEM),None)
 if memop is None or memop.mem.index==0: continue
 base_reg=memop.mem.base
 low=high=None
 for y in reversed(ins[max(0,i-8):i]):
  if y.mnemonic.lower().startswith("movw") and y.operands and y.operands[0].type==ARM_OP_REG and y.operands[0].reg==base_reg:
   low=imm(y); break
 for y in reversed(ins[max(0,i-8):i]):
  if y.mnemonic.lower().startswith("movt") and y.operands and y.operands[0].type==ARM_OP_REG and y.operands[0].reg==base_reg:
   high=imm(y); break
 if low is not None and high is not None and (((high<<16)|low)==TABLE):
  refs.append((x,memop.mem.index,memop.mem.disp))
# Table values are scalar thresholds, not code pointers.
vals=[word(TABLE+i*4) for i in range(4)]
lines=["# NDTP selector-indexed threshold table","",
 f"- Firmware: {HEX.name}",f"- Selector byte: 0x{SELECTOR:08X} (base 0x{BASE:08X} + 0x1F7)",
 f"- Table base: 0x{TABLE:08X}; four 32-bit scalar entries.",
 "- Static evidence only; no runtime selector values assumed.","",
 "## Table values",""]
for i,v in enumerate(vals):
 lines.append(f"- selector {i}: raw word 0x{v:08X}; unsigned threshold = {v}.")
lines += ["","**Correction:** these entries are numeric thresholds, not function pointers. The earlier callback-target interpretation was wrong; entries 0x14, 0x0A, 0x01, 0x01 are not valid Thumb code addresses.","",
 "## Indexed references found by constant-base scan",""]
for x,index,disp in refs:
 lines.append(f"- {fmt(x)} ; index={regname(index)} ; displacement=0x{disp:X}")
if not refs: lines.append("- no indexed table references found by the local MOVW/MOVT heuristic")
def window(start,end,title):
 lines.extend(["",f"## {title} ({start:#010x}..{end:#010x})",""])
 for x in ins:
  if start<=x.address<end and x.id and x.mnemonic not in (".byte",".word",".hword"):
   lines.append("- "+fmt(x))
window(0x0802485C,0x080248F4,"Reader 0x0802485C")
window(0x080423C6,0x08042418,"Reader 0x080423C6")
# Decode the TBB byte table at 0x080248C6 and its targets.
lines += ["","## TBB switch in reader 0x0802485C",""]
tb=0x080248C6
raw=read(tb,8)
lines.append(f"- Bytes at TBB table base 0x{tb:08X}: {raw.hex(' ')}")
for i,b in enumerate(raw[:4]):
 dest=tb+2*b
 lines.append(f"- selector case {i}: byte offset {b}; branch target 0x{dest:08X}")
 lines.extend("- "+fmt(x) for x in ins if dest<=x.address<dest+8 and x.id)
lines += ["","## Meaning and limits","",
 "- Both readers load the signed selector byte and, for selector 0..3, load a scalar threshold from 0x0805D034 + selector*4; selector outside this range uses threshold 1.",
 "- Reader 0x080423C6 computes available ring-buffer count from producer/consumer indices and returns 1 when count >= threshold, else 0.",
 "- Reader 0x0802485C uses the same threshold in its count comparison and then updates the selected ring-buffer index; the separate TBB controls the increment amount. Do not assume the TBB cases map identically until the byte table is checked.",
 "- Do not equate selector values with TIME modes without proving the writer/configuration mapping.",
 "- No claim of UART transmission, payload validity, or server receipt. Original HEX is read-only.",""]
OUT.write_text("\n".join(lines),encoding="utf-8")
print(f"Wrote {OUT}; table={[hex(x) for x in vals]}; indexed refs={len(refs)}")
