#!/usr/bin/env python3
"""Trace writers/readers of the NDTP callback companion byte at 0x20013E6F."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CsError, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-event-selector-writers.md"
BASE=0x20013C78
OFF=0x1F7
TARGET=BASE+OFF
WINDOWS=[
 (0x0804186C,0x080418B0,"primary configuration writer and notifier"),
 (0x08058E80,0x08058EE0,"secondary writer"),
 (0x08024850,0x080248A0,"signed reader"),
 (0x0803EE50,0x0803EE90,"reader"),
 (0x0803F170,0x0803F1B0,"reader"),
 (0x080423B0,0x080423F0,"reader"),
 (0x08042420,0x080424D8,"readers"),
 (0x080436F0,0x08043910,"NDTP task handler consumers"),
 (0x08044FF0,0x08045060,"reader"),
 (0x08045E50,0x08045E90,"reader"),
 (0x0804B190,0x0804B1D0,"reader"),
 (0x08050500,0x08050530,"reader"),
]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
ih=IntelHex(str(HEX))
def read(a,n): return bytes(ih[x] for x in range(a,a+n))
def fmt(x): return f"0x{x.address:08X}: {x.mnemonic} {x.op_str}"
def safe_operands(x):
 try: return x.operands
 except CsError: return ()
def target_call(x):
 if not x.id or x.mnemonic in (".byte",".word",".hword") or not x.group(CS_GRP_CALL): return None
 for o in safe_operands(x):
  if o.type==ARM_OP_IMM:return o.imm&~1
 return None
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
all_ins=[]
for lo,hi in runs: all_ins.extend(md.disasm(read(lo,hi-lo),lo))
L=["# NDTP event-selector companion byte","",
 f"- Firmware: {HEX.name}",
 f"- Target: 0x{TARGET:08X} = 0x{BASE:08X} + 0x{OFF:X}.",
 f"- Global decode: {len(all_ins):,} Thumb instructions.",
 "- Static evidence only; indirect callbacks and runtime values are not inferred.","",
 "## Direct references",""]
refs=[]
for x in all_ins:
 if not x.id or x.mnemonic in ('.byte','.word','.hword'):
  continue
 for o in safe_operands(x):
  if o.type==ARM_OP_MEM and o.mem.disp==OFF:
   refs.append((x, o.mem.base))
for x,b in refs:
 L.append(f"- {fmt(x)} (base register id {b})")
L += ["","## Targeted disassembly",""]
for lo,hi,label in WINDOWS:
 L += [f"### {label}: {lo:#010x}..{hi:#010x}",""]
 try: xs=list(md.disasm(read(lo,hi-lo),lo))
 except Exception as e:
  L.append(f"- ERROR: {e}");continue
 for x in xs:
  d=target_call(x); suf=f" ; BL -> {d:#010x}" if d is not None else ""
  for o in safe_operands(x):
   if o.type==ARM_OP_MEM and o.mem.disp==OFF:suf+=f" ; selector offset +0x{OFF:X}"
  L.append("- "+fmt(x)+suf)
 L.append("")
L += ["## Interpretation","",
 "- The task handler loads the byte using a base register materialized as 0x20013C78, so the effective address is 0x20013E6F (not 0x200141F7).",
 "- Compare both writers and all readers before assigning semantic names to values 0..3.",
 "- No claim of UART transmission or server receipt. Original HEX is read-only.",""]
OUT.write_text("\n".join(L),encoding="utf-8")
print(f"Wrote {OUT}; decoded={len(all_ins)}; references={len(refs)}")
