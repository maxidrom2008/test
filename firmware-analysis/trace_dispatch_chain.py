#!/usr/bin/env python3
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_OP_MEM, ARM_REG_PC
ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"dispatch-chain-trace.md"
ih=IntelHex(str(HEX)); mem={a:ih[a] for a in ih.addresses()}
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
def read_n(a,n):
    if any((a+i) not in mem for i in range(n)): return None
    return sum(mem[a+i]<<(8*i) for i in range(n))
targets={0x0802C8CC:"EFD1 event-flag setter wrapper",0x0802C876:"pending-state callback candidate",0x08053654:"pending-zero handler",0x08054236:"NDTP state-3 setter",0x0803BF06:"set EFD1 flag",0x0802C7D4:"selector sentinel-30 producer",0x0803EB4C:"selector-7 producer",0x0803F6D0:"selector-reset path",0x0803F50C:"parser that clears selector",0x0803F4D0:"selector parser caller",0x08034692:"timer-object callback branch",0x08053224:"selector-to-event-state thunk",0x08032FD0:"thunk tail target",0x0803ED00:"large event/state routine window",0x0803EE70:"event routine internal state handler",0x0803F018:"message-code range gate",0x08034004:"NDTP builder",0x08043710:"NDTP task",0x0804B1FC:"NDTP object callback",0x0804ACAE:"selector descriptor thunk",0x08032614:"selector descriptor callback",0x08031878:"scheduler event flag reader",0x08031A32:"scheduler event flag reader 2",0x08032FD0:"descriptor dispatcher",0x08043970:"selector text descriptor updater",0x08033010:"descriptor array writer"}
lines=["# Dispatch-chain static trace","",f"Input: {HEX.name}; {len(ins)} decoded instructions; {len(runs)} contiguous Flash ranges.","","## Direct control-flow references to candidate addresses",""]
refs=[]
for x in ins:
 if x.id==0: continue
 if x.group(CS_GRP_CALL) or x.group(CS_GRP_JUMP):
  for o in x.operands:
   if o.type==ARM_OP_IMM:
    d=o.imm&~1
    if d in targets or 0x0803ED00<=d<=0x0803F220:
     refs.append((x.address,d,x.mnemonic,x.op_str))
for a,d,m,o in refs: lines.append(f"- 0x{a:08X} -> 0x{d:08X} ({targets.get(d,'inside event routine')}): {m} {o}")
if not refs:lines.append("- none")
lines += ["","## Raw Flash pointer words (aligned and unaligned)",""]
ptrs={0x0802C8CD,0x0803BF07,0x0802C7D5,0x0803EB4D,0x0803F6D1,0x0803F50D,0x0803F4D1,0x08034693,0x08053225,0x08032FD1,0x0803ED01,0x0803EE71,0x08034005,0x08043711,0x0804B1FD,0x0804ACAF,0x08032615,0x0802C88D,0x0802C877,0x08053655,0x08053677,0x0805368F,0x08054237}
for p in sorted(ptrs):
 hits=[]
 for a in addrs:
  if a+3 in mem and sum(mem[a+j]<<(8*j) for j in range(4))==p:hits.append(a)
 lines.append(f"### Thumb pointer 0x{p:08X}: "+(", ".join(f"0x{x:08X}" for x in hits) if hits else "no raw occurrence"))
 for a in hits:
  lines.append(f"  bytes around 0x{a:08X}: "+" ".join(f"{mem.get(z,0):02X}" for z in range(max(a-16,addrs[0]),a+20))
)
lines += ["","## Computed callback-address and TBB/TBH references",""]
watch={0x0802C876,0x0802C8CC,0x08053654,0x08054236,0x0803BF06,0x0802C7D4,0x0804B1FC,0x0804ACAE,0x08032614,0x0803EB4C,0x0803F6D0}
# Resolve MOVW/MOVT and PC-relative literal constants that materialize watched code addresses.
low={}
for x in ins:
    if not x.id: continue
    ops=x.operands
    m=x.mnemonic.lower()
    if m.startswith("movw") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_IMM:
        low[ops[0].reg]=ops[1].imm & 0xFFFF
    elif m.startswith("movt") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_IMM:
        v=(low.get(ops[0].reg,0)|((ops[1].imm&0xFFFF)<<16))&0xFFFFFFFF
        if v&~1 in watch: lines.append(f"- MOVW/MOVT target 0x{v:08X} at 0x{x.address:08X}")
        low.pop(ops[0].reg,None)
    elif m.startswith("ldr") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM and ops[1].mem.base in (ARM_REG_PC,):
        a=((x.address+4)&~3)+ops[1].mem.disp
        v=read_n(a,4)
        if v is not None and (v&~1) in watch: lines.append(f"- PC literal at 0x{x.address:08X} loads 0x{v:08X} from 0x{a:08X}")
for x in ins:
    if not x.id: continue
    m=x.mnemonic.lower()
    if m not in ("tbb","tbh") or not x.operands or x.operands[0].type!=ARM_OP_MEM: continue
    base=x.address+4
    mo=x.operands[0].mem
    for i in range(32):
        off=read_n(base+(i if m=="tbb" else 2*i),1 if m=="tbb" else 2)
        if off is None: continue
        target=base+2*off
        if target in watch:
            lines.append(f"- {m.upper()} at 0x{x.address:08X}, table index {i}, table 0x{base:08X} -> 0x{target:08X}")
lines += ["","## Indirect call sites after callback-field loads",""]
indirect_sites=[]
for i,x in enumerate(ins):
    if not x.id: continue
    ops=x.operands
    if not (x.mnemonic.lower().startswith("ldr") and len(ops)>=2 and ops[0].type==ARM_OP_REG and ops[1].type==ARM_OP_MEM): continue
    disp=ops[1].mem.disp
    if disp not in (0x0C,0x18,0xF8,0x114,0x5B8,0x5C0): continue
    dst=ops[0].reg
    for y in ins[i+1:i+5]:
        if not y.id: continue
        if y.mnemonic.lower().startswith(("blx","bx")) and y.operands and y.operands[0].type==ARM_OP_REG and y.operands[0].reg==dst:
            indirect_sites.append((x,y,disp,md.reg_name(ops[1].mem.base)))
            break
for x,y,disp,base in indirect_sites:
    lines.append(f"- load 0x{x.address:08X}: {x.op_str} (base {base}, displacement 0x{disp:X}) -> {y.mnemonic} at 0x{y.address:08X}")
if not indirect_sites: lines.append("- none")
lines += ["","## Disassembly windows",""]
for lo,hi,label in [(0x0802C7D4,0x0802C870,"selector sentinel-30 producer"),(0x0802C8CC,0x0802C8F4,"EFD1 event-flag setter wrapper"),(0x0803BF00,0x0803BF14,"EFD1 flag setter"),(0x0803EB4C,0x0803EB80,"selector-7 producer"),(0x0803F4D0,0x0803F7A0,"parser and selector-reset path"),(0x08034670,0x080346B0,"timer callback branch (global object 0x200001E0)"),(0x08032F90,0x08033040,"tail target 0x08032FD0"),(0x08053180,0x08053248,"preceding function and selector thunk"),(0x08053224,0x08053244,"selector thunk"),(0x0803EC00,0x0803EE70,"event routine prologue and first half"),(0x0803EE70,0x0803F0D8,"event routine message-code branch"),(0x0803F0D0,0x0803F220,"event routine continuation"),(0x08043780,0x08043810,"NDTP task caller"),(0x0804B182,0x0804B1FC,"NDTP callback installer 0x0804B182"),(0x0804B1FC,0x0804B2E0,"callback 0x0804B1FC first CFG block"),(0x0804B284,0x0804B360,"callback 0x0804B1FC out-of-line block and flag read"),(0x0804ACAE,0x0804ACC0,"selector descriptor thunk"),(0x08032614,0x08032680,"selector descriptor callback"),(0x08031860,0x08031910,"scheduler dispatch flag and task loop"),(0x080319E0,0x08031A70,"scheduler second event flag path"),(0x08031B80,0x08031C50,"descriptor callback array consumer 1"),(0x08031D80,0x08031E30,"descriptor callback array consumer 2"),(0x08032FD0,0x08033070,"descriptor dispatcher and source array copy"),(0x08042710,0x08042770,"descriptor source array setup"),(0x08043970,0x08043A00,"selector text descriptor updater"),(0x080536F0,0x08053830,"descriptor source array writers"),(0x0802C876,0x0802C8CC,"pending-state callback and helper tails"),(0x08053654,0x080536A8,"pending-zero handler and event dispatch"),(0x08054230,0x08054250,"NDTP state-3 setter"),(0x0802D5C0,0x0802D620,"mode-code decoder and config writer"),(0x08031780,0x08031830,"scheduler task-record initialization"),(0x08042F00,0x08042F60,"task callback config validation"),(0x08058E98,0x08058F40,"task callback config initialization"),(0x0802C88C,0x0802C8CC,"pending-flag callback body"),(0x08031910,0x08031990,"scheduler task loop tail and callback dispatch")]:
 lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
 for x in ins:
  if lo<=x.address<hi:lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
 lines.append("")
lines += ["## Static conclusions","",
"- A direct BL/B reference proves only a static edge; conditional execution is not established.",
"- A raw pointer match identifies a possible callback/table entry but not its owning dispatch table.",
"- The candidate thunk at 0x08053224 reads 0x20002C51, writes 0x20014960, then tail-branches to 0x08032FD0. Its caller/registration still has to be identified.",
"- The event handler's message code is copied to object +0x5DE only on the <=28 path at 0x0803F018..0x0803F04C.",
"- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; {len(refs)} direct refs to target region.")
