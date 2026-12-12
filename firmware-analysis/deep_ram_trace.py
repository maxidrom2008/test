#!/usr/bin/env python3
"""Second-pass conservative Thumb data-flow scan for RAM object initialization.

Tracks immediate constants, MOVW/MOVT, PC-relative literal loads, register moves,
and simple ADD/SUB immediates. Reports every load/store whose effective address
can be resolved into the suspect globals and every call site to their consumers.
This is static evidence only; it does not emulate runtime branches.
"""
from pathlib import Path
from collections import defaultdict
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"deep-ram-trace.md"
ih=IntelHex(str(HEX))
mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
flash=sorted(a for a in mem if 0x08000000<=a<0x09000000)
runs=[]
if flash:
    s=p=flash[0]
    for a in flash[1:]:
        if a!=p+1:
            if p-s>=8:runs.append((s,p+1))
            s=a
        p=a
    if p-s>=8:runs.append((s,p+1))
insns=[]
for s,e in runs:
    insns.extend(md.disasm(bytes(mem[a] for a in range(s,e)),s))
insns.sort(key=lambda x:x.address)

# Resolve PC-relative literal pool words and perform a conservative linear
# register-constant propagation. Clear state at discontinuities and calls.
TARGET_LO,TARGET_HI=0x20000080,0x20000200
regs={}
events=[]
calls=[]
prev_end=None
for ins in insns:
    if ins.id==0:
        regs.clear(); prev_end=None; continue
    if prev_end is not None and ins.address!=prev_end:
        regs.clear()
    prev_end=ins.address+ins.size
    m=ins.mnemonic.lower(); ops=ins.operands
    # Destination register constant updates.
    if len(ops)>=2 and ops[0].type==ARM_OP_REG:
        rd=ops[0].reg
        val=None
        if m.startswith("movt") and ops[1].type==ARM_OP_IMM:
            if rd in regs: val=((ops[1].imm&0xffff)<<16)|(regs[rd]&0xffff)
        elif m.startswith("movw") and ops[1].type==ARM_OP_IMM:
            val=ops[1].imm&0xffff
        elif m.startswith("movs") and ops[1].type==ARM_OP_IMM:
            val=ops[1].imm&0xffffffff
        elif m=="mov" and ops[1].type==ARM_OP_IMM:
            val=ops[1].imm&0xffffffff
        elif m=="mov" and ops[1].type==ARM_OP_REG:
            val=regs.get(ops[1].reg)
        elif m.startswith("ldr") and ops[1].type==ARM_OP_MEM:
            memop=ops[1].mem
            if memop.base==md.reg_name(16) or md.reg_name(memop.base)=="pc":
                lit=((ins.address+4)&~3)+memop.disp
                if all(a in mem for a in range(lit,lit+4)):
                    val=sum(mem[lit+j]<<(8*j) for j in range(4))
            elif memop.base in regs and memop.index==0:
                ea=(regs[memop.base]+memop.disp)&0xffffffff
                if all(a in mem for a in range(ea,ea+4)):
                    val=sum(mem[ea+j]<<(8*j) for j in range(4))
        elif m.startswith(("add","adds","sub","subs")) and ops[1].type==ARM_OP_REG:
            src=regs.get(ops[1].reg)
            imm=next((o.imm for o in ops[2:] if o.type==ARM_OP_IMM),None)
            if src is not None and imm is not None:
                val=(src+imm if m.startswith("add") else src-imm)&0xffffffff
        elif m.startswith("ldr") and ops[1].type==ARM_OP_REG:
            val=regs.get(ops[1].reg)
        if val is not None: regs[rd]=val
        elif m.startswith(("ldr","mov","add","sub","adr","eor","orr","and")): regs.pop(rd,None)

    # Resolve all memory operands (including writes) against tracked base/index.
    for op in ops:
        if op.type!=ARM_OP_MEM: continue
        base=regs.get(op.mem.base)
        index=(regs.get(op.mem.index,0) or 0) if op.mem.index else 0
        if base is None: continue
        ea=(base+index+op.mem.disp)&0xffffffff
        if TARGET_LO<=ea<TARGET_HI:
            direction="WRITE" if m.startswith(("str","stm","push")) else "READ"
            events.append((ins.address,ea,direction,ins.mnemonic+" "+ins.op_str))
    if m.startswith(("bl","blx")):
        target=None
        for op in ops:
            if op.type==ARM_OP_IMM: target=op.imm&~1
        calls.append((ins.address,target,ins.mnemonic+" "+ins.op_str))
        # Caller-saved values are not trusted across calls.
        for r in list(regs):
            if md.reg_name(r) in ("r0","r1","r2","r3","r12","lr"): regs.pop(r,None)

lines=["# Deep static trace of suspect RAM globals","",
       f"Decoded {len(insns):,} Thumb instructions from {len(runs)} contiguous Flash ranges.",
       "This pass resolves MOVW/MOVT, PC-relative literal loads, register moves, and simple immediate arithmetic. It is conservative and does not emulate branches or indirect calls.","",
       "## Every resolved access to 0x20000080..0x200001FF",""]
for a,ea,d,txt in sorted(set(events)):
    lines.append(f"- 0x{a:08X}: {d} [0x{ea:08X}] — {txt}")
if not events: lines.append("- no accesses resolved")
lines += ["","## Resolved writes into NAVSCR candidate array 0x200000F0..0x2000015F",""]
writes=[x for x in events if x[2]=="WRITE" and 0x200000F0<=x[1]<0x20000160]
for a,ea,d,txt in sorted(set(writes)):
    lines.append(f"- 0x{a:08X} -> 0x{ea:08X}: {txt}")
if not writes: lines.append("- no direct writes resolved by this pass")
lines += ["","## Calls in nearby code regions",""]
for a,t,txt in calls:
    if 0x08001700<=a<0x08002000 or 0x08033D00<=a<0x08034300 or 0x08043600<=a<0x08043A00:
        lines.append(f"- 0x{a:08X} -> "+(f"0x{t:08X}" if t is not None else "indirect/unknown")+f": {txt}")
# Show startup/reset code and the register arguments at the NAVSCR formatter call.
lines += ["","## Vector table and reset entry",""]
def read32(a):
    if all(x in mem for x in range(a,a+4)):
        return sum(mem[a+j]<<(8*j) for j in range(4))
    return None
initial_sp=read32(0x08000000)
reset_vec=read32(0x08000004)
lines.append("- Initial MSP: "+(f"0x{initial_sp:08X}" if initial_sp is not None else "unavailable"))
lines.append("- Reset vector: "+(f"0x{reset_vec:08X}" if reset_vec is not None else "unavailable"))
for a in (0x080002C4,0x080002C8):
    v=read32(a)
    lines.append(f"- Reset literal @0x{a:08X}: "+(f"0x{v:08X}" if v is not None else "unavailable"))
lines += ["","## Startup initializer descriptor table near 0x080001E0","",
          "The reset startup code calls a routine at 0x080001B4, which walks descriptors beginning at an address computed from 0x080001E0. The raw words below are shown to identify constructor/initializer targets; they are not assumed to be RAM-table initializers.",""]
for a in range(0x080001E0,0x080002A0,4):
    v=read32(a)
    if v is not None:
        lines.append(f"- 0x{a:08X}: 0x{v:08X}")
if reset_vec is not None:
    reset_pc=reset_vec&~1
    lines.append(f"- Reset code begins at 0x{reset_pc:08X}")
    lines.append("### Reset handler instructions")
    for x in insns:
        if reset_pc<=x.address<reset_pc+0x180:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += ["","## Startup memory-initialization descriptors at 0x0800EED4","",
          "The reset path calls 0x080001B4, whose descriptor walker resolves the two relative bounds stored at 0x080001E0/0x080001E4 to 0x0800EED4..0x0800EEF4. The walker loads four words per descriptor as source, destination, end/length, and initializer function pointer. The values below are raw and should be checked against the actual initializer routine semantics.",""]
for a in (0x0800EED4,0x0800EEE4):
    vals=[read32(a+4*i) for i in range(4)]
    lines.append(f"- descriptor @0x{a:08X}: "+", ".join("—" if v is None else f"0x{v:08X}" for v in vals))
lines.append("### First 0x1B0 bytes as vector words")
for a in range(0x08000000,0x080001B0,4):
    v=read32(a)
    if v is not None and (a==0x08000000 or a==0x08000004 or (v&0xFF000001)==0x08000001):
        lines.append(f"- vector word @0x{a:08X}: 0x{v:08X}")
lines += ["","## NDTP builder and task call-site context",""]
for lo,hi in [(0x080001AC,0x08000244),(0x0800147C,0x08001580),(0x08034004,0x08034210),(0x08043780,0x080437D0),(0x0800EED4,0x0800EEF8)]:
    lines.append(f"### 0x{lo:08X}..0x{hi:08X}")
    for x in insns:
        if lo<=x.address<hi:
            lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")

# Search initialized Flash for little-endian words in the suspect RAM-object
# window, including object bases and the proposed table range.
ram_literal_hits=[]
for a in flash:
    if a%4 or a+3 not in mem: continue
    v=mem[a]|mem[a+1]<<8|mem[a+2]<<16|mem[a+3]<<24
    if 0x20000080<=v<0x20000200:
        ram_literal_hits.append((a,v))
lines += ["","## Flash words containing RAM addresses in 0x20000080..0x200001FF",""]
for a,v in ram_literal_hits:
    lines.append(f"- 0x{a:08X}: 0x{v:08X}")
if not ram_literal_hits: lines.append("- none found")

lines += ["","## Interpretation guardrails","",
          "- A reported WRITE is a statically resolved instruction address, not proof the branch executes.",
          "- Missing writes do not rule out STM with unresolved base, DMA, generic memcpy, or pointer-based initialization.",
          "- Reads of the first words by the interrupt handler and by the formatter remain a strong alias candidate; lifetime must be established.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}: {len(events)} resolved accesses, {len(writes)} writes in NAVSCR range.")
