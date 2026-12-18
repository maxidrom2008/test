#!/usr/bin/env python3
"""Decode the immediate NDTP builder callees and TIME-mode branch continuations."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-builder-callees-and-time-branches.md"
WINDOWS=[
 (0x08033F70,0x08034004,"builder buffer initializer/formatter"),
 (0x08033E30,0x08033F70,"record append primitive and helpers"),
 (0x08033DB0,0x08033E30,"record finalizer"),
 (0x08033E50,0x08033F70,"record field append helper"),
 (0x08033E8C,0x08033F70,"record field append helper"),
 (0x08033F78,0x08034004,"alternate builder entry"),
 (0x08035AE8,0x08035C00,"slot-4 builder helper"),
 (0x08039CCC,0x08039D90,"TIME mode 0/3 branch continuation"),
 (0x08039B5C,0x08039CCC,"RTC change detector main path"),
 (0x08043710,0x080438D8,"NDTP task handler full control flow"),
]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
ih=IntelHex(str(HEX))
def read(a,n): return bytes(ih[x] for x in range(a,a+n))
def fmt(x): return f"0x{x.address:08X}: {x.mnemonic} {x.op_str}"
def call(x):
 if not x.id or x.mnemonic in (".byte",".word",".hword") or not x.group(CS_GRP_CALL): return None
 for o in x.operands:
  if o.type==ARM_OP_IMM: return o.imm&~1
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
targets={0x08033F70,0x08033E30,0x08033DB0,0x08033E50,0x08033E8C,0x08033F78,0x08035AE8,0x08039CCC,0x08043710}
refs={a:[] for a in targets}
for x in all_ins:
 d=call(x)
 if d in refs: refs[d].append(x)
L=["# NDTP builder callees and TIME branch continuations","",
 f"- Firmware: {HEX.name}",
 f"- Global decode: {len(all_ins):,} Thumb instructions.",
 "- Focus: immediate callees of builder 0x08034004, alternate task-handler builder branches, and the 0/3 RTC-detector continuation.",
 "- Direct xrefs are static; indirect callbacks and runtime paths are not inferred.","","## Direct callsites",""]
for a in sorted(targets):
 L += [f"### {a:#010x}",""]
 L += [f"- {fmt(x)}" for x in refs[a]] or ["- No direct callsites."]
 L.append("")
L += ["## Function disassembly windows",""]
for lo,hi,label in WINDOWS:
 L += [f"### {label}: {lo:#010x}..{hi:#010x}",""]
 try: xs=list(md.disasm(read(lo,hi-lo),lo))
 except Exception as e:
  L.append(f"- ERROR: {e}"); continue
 for x in xs:
  if not x.id or x.mnemonic in (".byte",".word",".hword"):
   L.append("- "+fmt(x)); continue
  d=call(x); suf=f" ; BL -> {d:#010x}" if d is not None else ""
  for o in x.operands:
   if o.type==ARM_OP_MEM and o.mem.disp in (0x1B8,0x1BA,0x5DE,0x604,0x5EC,0x658,0x65C,0x60,0x64):
    suf+=f" ; disp +0x{o.mem.disp:X}"
  L.append("- "+fmt(x)+suf)
 L.append("")
L += ["## Evidence interpretation","",
 "- Builder 0x08034004 explicitly sets R0=object+0x1B8 and calls 0x08033F70, then calls 0x08033E50 before selecting a record branch from the per-slot signed halfword at object slot offset +0x604 (or +0x606 when negative).",
 "- The task handler's direct builder call at 0x080437AE is one specific branch; alternate paths may call 0x08033F78 or other helpers, and should not be conflated.",
 "- The TIME detector's mode 0/3 branch jumps to 0x08039CCC. Decode that continuation to see what it preserves or clears compared with the non-0/3 path.",
 "- No claim of UART completion or server receipt. Original HEX is read-only.",""]
OUT.write_text("\n".join(L),encoding="utf-8")
print(f"Wrote {OUT}; decoded={len(all_ins)}; windows={len(WINDOWS)}; target_xrefs={sum(map(len,refs.values()))}")
