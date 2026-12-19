#!/usr/bin/env python3
"""Find direct callers and argument setup for selector-indexed ring-buffer threshold readers."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CsError, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM
ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"selector-threshold-callers.md"
TARGETS={0x0802485C:"threshold-and-index updater",0x080423C6:"threshold readiness predicate"}
ih=IntelHex(str(HEX)); md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
flash=sorted(a for a in ih.addresses() if 0x08000000<=a<0x09000000)
def read(a,n):return bytes(ih[x] for x in range(a,a+n))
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
for lo,hi in runs:ins.extend(md.disasm(read(lo,hi-lo),lo))
ins.sort(key=lambda x:x.address)
def operands(x):
 try:return x.operands
 except CsError:return ()
def target(x):
 if not x.id or not x.group(CS_GRP_CALL):return None
 for o in operands(x):
  if o.type==ARM_OP_IMM:return o.imm&~1
 return None
lines=["# Callers of selector-indexed ring-buffer threshold readers","",
 f"- Firmware: {HEX.name}","- Selector source: signed byte 0x20013E6F.",
 "- Reader 0x0802485C selects threshold 20/10/1/1 and updates a ring-buffer index.",
 "- Reader 0x080423C6 returns whether available ring-buffer count meets threshold.",
 "- Direct calls only; indirect calls and runtime call frequency are not inferred.",""]
hits={t:[] for t in TARGETS}
for i,x in enumerate(ins):
 t=target(x)
 if t in hits:hits[t].append(i)
for t,label in TARGETS.items():
 lines += [f"## {label}: 0x{t:08X}",f"- Direct callers found: {len(hits[t])}",""]
 for i in hits[t]:
  x=ins[i]
  lines.append(f"### Callsite 0x{x.address:08X}")
  for y in ins[max(0,i-24):min(len(ins),i+8)]:
   if y.id and y.mnemonic not in (".byte",".word",".hword"):
    lines.append(f"- 0x{y.address:08X}: {y.mnemonic} {y.op_str}")
  lines.append("")
lines += ["## Limits","",
 "- Recovering the argument passed in R0 requires tracking the caller's dataflow beyond the local window; do not infer object identity from proximity alone.",
 "- This report does not establish which selector values occur at runtime or prove packet transmission/server receipt.",""]
OUT.write_text("\n".join(lines),encoding="utf-8")
print(f"Wrote {OUT}; callers="+", ".join(f"{t:#x}:{len(h)}" for t,h in hits.items()))
