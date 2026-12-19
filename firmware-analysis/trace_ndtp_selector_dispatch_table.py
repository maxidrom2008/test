#!/usr/bin/env python3
"""Decode selector dispatch table at 0x0805D034 and trace its targets."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-selector-dispatch-table.md"
TABLE=0x0805D034
BASE=0x20013C78
TARGET=BASE+0x1F7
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
by={x.address:x for x in ins if x.id and x.mnemonic not in (".byte",".word",".hword")}
def fmt(x): return f"0x{x.address:08X}: {x.mnemonic} {x.op_str}"
def imm_target(x):
 for o in x.operands:
  if o.type==ARM_OP_IMM:return o.imm&~1
 return None
def cfg(entry,limit=220):
 todo=[entry]; seen=set(); body=[]; switches=[]
 while todo and len(body)<limit:
  pc=todo.pop(0)
  while pc in by and pc not in seen and len(body)<limit:
   x=by[pc]; seen.add(pc); body.append(x); nxt=x.address+x.size; mn=x.mnemonic.lower()
   if mn in ("bx","pop","pop.w") and ("lr" in x.op_str or "pc" in x.op_str): break
   if x.group(CS_GRP_CALL): pc=nxt; continue
   if mn in ("tbb","tbh"):
    scale=1 if mn=="tbb" else 2; tb=x.address+4; count=4
    for p in reversed(ins):
     if p.address>=x.address: continue
     if x.address-p.address>0x20: break
     if p.mnemonic.lower().startswith("cmp"):
      vals=[o.imm for o in p.operands if o.type==ARM_OP_IMM]
      if vals and 0<=vals[-1]<32: count=vals[-1]+1
      break
    for i in range(count):
     off=ih[tb+i*scale] if scale==1 else ih[tb+i*scale]|(ih[tb+i*scale+1]<<8)
     dest=tb+2*off
     switches.append((x.address,i,dest)); todo.append(dest)
    break
   if x.group(CS_GRP_JUMP):
    dest=imm_target(x)
    cond=mn.startswith(("beq","bne","bhi","blo","bhs","bls","bgt","blt","bge","ble","bpl","bmi","cbz","cbnz"))
    if dest is not None and 0x08000000<=dest<0x09000000: todo.append(dest)
    if cond: pc=nxt; continue
    break
   pc=nxt
 return sorted(body,key=lambda x:x.address),switches

lines=["# NDTP selector dispatch table and callback targets","",
 f"- Firmware: {HEX.name}",f"- Selector byte: 0x{TARGET:08X} (base 0x{BASE:08X} + 0x1F7)",
 f"- Table base: 0x{TABLE:08X}; four 32-bit entries.", "- Static analysis only; no runtime values assumed.","",
 "## Table entries",""]
targets=[]
for i in range(4):
 v=word(TABLE+4*i); entry=v&~1
 targets.append(entry)
 lines.append(f"- selector {i}: raw=0x{v:08X}; code entry=0x{entry:08X}" if v else f"- selector {i}: raw=0x00000000 (null)")
lines += ["","## Dispatch reader at 0x0802485C",""]
body,_=cfg(0x0802485C,120)
for x in body: lines.append("- "+fmt(x))
lines += ["","## Related reader at 0x080423C6",""]
body,_=cfg(0x080423C6,140)
for x in body: lines.append("- "+fmt(x))
lines += ["","## Callback target CFGs",""]
for entry in sorted(set(t for t in targets if t)):
 body,sw=cfg(entry,260)
 lines.append(f"### Entry 0x{entry:08X}; CFG instructions={len(body)}")
 for x in body: lines.append("- "+fmt(x))
 for a,i,d in sw: lines.append(f"- TBB/TBH case {i} at 0x{a:08X} -> 0x{d:08X}")
 calls=[x for x in body if x.group(CS_GRP_CALL)]
 lines.append("Calls:")
 lines.extend(["- "+fmt(x)+(f" -> 0x{imm_target(x):08X}" if imm_target(x) is not None else " (indirect)") for x in calls] or ["- none"])
 lines.append("")
lines += ["## Handler callback and selector branch",""]
for entry in (0x0802C602,0x0802C596,0x0803DE8E,0x0803DF0E,0x08036588,0x080423C6):
 body,sw=cfg(entry,220)
 lines.append(f"### 0x{entry:08X}; CFG instructions={len(body)}")
 for x in body: lines.append("- "+fmt(x))
 for a,i,d in sw: lines.append(f"- TBB/TBH case {i} at 0x{a:08X} -> 0x{d:08X}")
 lines.append("")
lines += ["## Interpretation limits","",
 "- The table is indexed by the signed selector byte only after a bounds check (selector 0..3); values outside that range take a fallback path.",
 "- Table entries are treated as Thumb function pointers only when the raw word is nonzero; actual invocation depends on the surrounding state and control flow.",
 "- Do not equate selector values with TIME modes without proving the writer/configuration mapping.",
 "- No claim of UART transmission, payload validity, or server receipt. Original HEX is read-only.",""]
OUT.write_text("\n".join(lines),encoding="utf-8")
print(f"Wrote {OUT}; table={[hex(x) for x in targets]}; decoded={len(ins)}")
