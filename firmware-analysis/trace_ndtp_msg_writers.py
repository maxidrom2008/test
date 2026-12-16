#!/usr/bin/env python3
"""Find direct and computed writes to NDTP MSG byte 0x20015496."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL, CS_GRP_JUMP
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-msg-writers.md"
OBJECT=0x20014EB8
FIELD=OBJECT+0x5DE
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

def immop(x):
    return next((o.imm&0xFFFFFFFF for o in x.operands if o.type==ARM_OP_IMM),None)
def rn(reg):
    return md.reg_name(reg).lower()
def is_store(x):
    m=x.mnemonic.lower()
    return m.startswith(("str","stm","stc"))
def call_write_info(target,args):
    if target is None:
        return None
    t=target & ~1
    dest=None; size=None
    if t in (0x08020F0A,0x08020F4E,0x08020630):
        dest,size=args[0],args[1]
    elif t==0x08020D78:
        dest,size=args[0],args[2]
    elif t==0x08020604:
        dest=args[0]
    if isinstance(dest,int) and OBJECT <= dest < OBJECT+0x1000:
        return dest,size
    return None
def mem_ea(x,regs):
    for o in x.operands:
        if o.type!=ARM_OP_MEM: continue
        base=regs.get(rn(o.mem.base))
        if base is None: continue
        idx=regs.get(rn(o.mem.index)) if o.mem.index else 0
        if o.mem.index and idx is None: continue
        scale=o.mem.scale if o.mem.scale else 1
        return (base+o.mem.disp+(idx*scale if idx is not None else 0))&0xFFFFFFFF
    return None

lines=["# NDTP MSG writer and computed-address scan","",
       f"- Firmware: {HEX.name}",
       f"- NDTP object base: 0x{OBJECT:08X}",
       f"- MSG byte address: 0x{FIELD:08X} (offset +0x5DE)",
       "- This is a conservative static scan, not runtime proof.",
       "- It tracks local MOV/MOVW/MOVT/ADD/SUB register constants from each materialization; branches end a local trace to avoid crossing basic blocks.",
       "- Bulk-copy routines, indirect pointers, and memory aliases may require separate interprocedural analysis.","",
       "## Direct decoded operands with displacement +0x5DE",""]
direct=[]
for x in ins:
    if not x.id: continue
    for o in x.operands:
        if o.type==ARM_OP_MEM and o.mem.disp==0x5DE:
            direct.append(x); break
for x in direct: lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
if not direct: lines.append("- none")

lines += ["","## Computed effective-address candidates from OBJECT/FIELD materializations",""]
candidates=set()
slot_candidates=set()
TRACKED_OFFSETS=(0x8,0x10,0x14,0x1C,0x20,0x28,0x60,0x64,0x65,0x178,0x1A0,0x5BA,0x5BC,0x5C0,0x5DE,0x5E0,0x5E4,0x5E8,0x5EC,0x5F6,0x5F8,0x668,0x6AC)
call_candidates=set()
mat_count=0
for i,x in enumerate(ins):
    if not x.id or x.mnemonic.lower()!="movw" or len(x.operands)<2 or x.operands[0].type!=ARM_OP_REG: continue
    low=immop(x)
    if low not in (OBJECT&0xFFFF,FIELD&0xFFFF): continue
    dest=rn(x.operands[0].reg)
    match=None
    for j in range(i+1,min(i+5,len(ins))):
        y=ins[j]
        if y.address>x.address+12: break
        if y.id and y.mnemonic.lower()=="movt" and y.operands and y.operands[0].type==ARM_OP_REG and rn(y.operands[0].reg)==dest and immop(y)==0x2001:
            match=j; break
    if match is None: continue
    mat_count+=1
    regs={dest:(OBJECT if low==(OBJECT&0xFFFF) else FIELD)}
    for y in ins[match+1:min(match+129,len(ins))]:
        if not y.id or y.address-ins[match].address>0x100: break
        m=y.mnemonic.lower()
        if y.group(CS_GRP_CALL):
            args=tuple(regs.get(r) for r in ("r0","r1","r2","r3"))
            if any(isinstance(v,int) and OBJECT <= v < OBJECT+0x1000 for v in args):
                call_candidates.add((y.address,immop(y),args,x.address))
            # Track known memory-write helpers using their actual ABI signatures.
            write_info=call_write_info(immop(y),args)
            if write_info is not None:
                call_candidates.add((y.address,immop(y),args,x.address))
        if is_store(y):
            ea=mem_ea(y,regs)
            if ea is not None:
                if ea<=FIELD<ea+4:
                    candidates.add((y.address,ea,y.mnemonic,y.op_str,x.address))
                if ea in tuple(OBJECT+off for off in TRACKED_OFFSETS):
                    src=rn(y.operands[0].reg) if y.operands and y.operands[0].type==ARM_OP_REG else "?"
                    slot_candidates.add((y.address,ea,y.mnemonic,f"{y.op_str}; src={src} value={regs.get(src)}",x.address))
        ops=y.operands
        if ops and ops[0].type==ARM_OP_REG:
            d=rn(ops[0].reg)
            val=None
            if m.startswith("mov") and len(ops)>1 and ops[1].type==ARM_OP_REG:
                val=regs.get(rn(ops[1].reg))
            elif m in ("mov","movs") and len(ops)>1 and ops[1].type==ARM_OP_IMM:
                val=ops[1].imm&0xFFFFFFFF
            elif m in ("mov","movs") and len(ops)>1 and ops[1].type==ARM_OP_IMM:
                val=ops[1].imm&0xFFFFFFFF
            elif m.startswith(("add","sub")) and len(ops)>=3 and ops[1].type==ARM_OP_REG:
                base=regs.get(rn(ops[1].reg))
                amount=next((o.imm for o in ops[2:] if o.type==ARM_OP_IMM),None)
                if base is not None and amount is not None:
                    val=(base+amount if m.startswith("add") else base-amount)&0xFFFFFFFF
            elif m.startswith(("ldr","mov","movw","movt","eor","orr","and","lsl","lsr","mul")):
                val=None
            if val is not None: regs[d]=val
            elif d in regs: regs.pop(d,None)
        if y.group(CS_GRP_CALL):
            for r in ("r0","r1","r2","r3","r12","lr"): regs.pop(r,None)
        if y.group(CS_GRP_JUMP): break
# Seed functions that receive OBJECT through their ABI argument registers.
seed_calls=set()
seed_stores=set()
seed_slot_stores=set()
by_addr={x.address:i for i,x in enumerate(ins) if x.id}
def scan_seed(start, initial, label, max_count=240):
    idx=by_addr.get(start)
    if idx is None:
        return
    regs=dict(initial)
    for y in ins[idx:idx+max_count]:
        if not y.id:
            continue
        m=y.mnemonic.lower()
        if y.group(CS_GRP_CALL):
            args=tuple(regs.get(r) for r in ("r0","r1","r2","r3"))
            if any(isinstance(v,int) and OBJECT <= v < OBJECT+0x1000 for v in args):
                seed_calls.add((y.address,immop(y),args,label))
            write_info=call_write_info(immop(y),args)
            if write_info is not None:
                seed_calls.add((y.address,immop(y),args,label))
        if is_store(y):
            ea=mem_ea(y,regs)
            if ea is not None:
                if ea <= FIELD < ea+4:
                    seed_stores.add((y.address,ea,y.mnemonic,y.op_str,label))
                if ea in tuple(OBJECT+off for off in TRACKED_OFFSETS):
                    src=rn(y.operands[0].reg) if y.operands and y.operands[0].type==ARM_OP_REG else "?"
                    seed_slot_stores.add((y.address,ea,y.mnemonic,f"{y.op_str}; src={src} value={regs.get(src)}",label))
        ops=y.operands
        if ops and ops[0].type==ARM_OP_REG:
            d=rn(ops[0].reg)
            val=None
            if m.startswith("mov") and len(ops)>1 and ops[1].type==ARM_OP_REG:
                val=regs.get(rn(ops[1].reg))
            elif m.startswith(("add","sub")) and len(ops)>=3 and ops[1].type==ARM_OP_REG:
                base=regs.get(rn(ops[1].reg))
                amount=next((o.imm for o in ops[2:] if o.type==ARM_OP_IMM),None)
                if base is not None and amount is not None:
                    val=(base+amount if m.startswith("add") else base-amount)&0xFFFFFFFF
            if val is not None:
                regs[d]=val
            elif d in regs:
                regs.pop(d,None)
        if y.group(CS_GRP_CALL):
            for r in ("r0","r1","r2","r3","r12","lr"):
                regs.pop(r,None)
        if y.group(CS_GRP_JUMP):
            conditional=m.startswith(("beq","bne","bhi","blo","bhs","bls","bgt","blt","bge","ble","bpl","bmi","bvc","bvs","cbz","cbnz"))
            if not conditional:
                break
        if m in ("bx","pop") and ("lr" in y.op_str or "pc" in y.op_str):
            break

seed_functions = {
    0x0804D200: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D27E: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D426: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D472: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D4AC: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D4F2: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D524: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D562: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D57E: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D5A2: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D5DA: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D5FE: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D61A: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D650: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D678: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D692: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D6B8: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D6DA: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D6FE: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D70A: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D730: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D75A: ({"r4":OBJECT}, "global state target R4=OBJECT"),
    0x0804D4A2: ({"r4":OBJECT,"r0":4}, "state 0->4 store"),
    0x0804D4EA: ({"r4":OBJECT,"r0":0}, "state reset store"),
    0x0804D2C0: ({"r4":OBJECT,"r0":0}, "state reset store"),
    0x0804D1B0: ({"r1":OBJECT,"r0":2}, "state 1->2 store"),
    0x0804D1D0: ({"r1":OBJECT,"r0":4}, "state 3->4 store"),
    0x0804D2DE: ({"r4":OBJECT,"r0":0xFF}, "timeout marker store"),
    0x0804D77E: ({"r4":OBJECT,"r0":0xFF}, "timeout marker store"),
    0x0804D034: ({"r5":OBJECT,"r6":0}, "task timeout state reset store"),
    0x0804AFBA: ({"r1":OBJECT,"r2":0}, "NO DIALTONE/NO ANSWER/BUSY/NO CARRIER state reset"),
    0x0804CBAA: ({"r1":OBJECT,"r2":0}, "MISSED_CALL state reset"),
    0x0804B3CC: ({"r4":OBJECT,"r0":1}, "RING state activation store"),
    0x080427BC: ({"r4":OBJECT,"r0":1}, "state activation store"),
    0x0804D190: ({"r1":OBJECT}, "owner state machine R1=OBJECT"),
    0x08048D34: ({"r1":OBJECT}, "state machine R1=OBJECT"),
    0x0804CBB0: ({"r1":OBJECT,"r0":0x20015598}, "object constructor R1=OBJECT"),
    0x0804AFC0: ({"r0":OBJECT,"r1":0x20000078}, "input parser R0=OBJECT"),
    0x0804AF90: ({"r0":OBJECT}, "object initializer R0=OBJECT"),
    0x0804F454: ({"r0":OBJECT}, "sentinel initializer R0=OBJECT"),
    0x080539C4: ({"r1":OBJECT,"r0":0x2001EFCC}, "callback initializer R1=OBJECT"),
    0x0804B36C: ({"r0":OBJECT}, "object state initializer R0=OBJECT"),
    0x0804E714: ({"r1":OBJECT}, "callback table registrar R1=OBJECT"),
    0x08043710: ({"r0":OBJECT}, "NDTP task handler R0=OBJECT"),
    0x080332B0: ({"r1":OBJECT}, "NDTP state helper R1=OBJECT"),
    0x080432E4: ({"r0":OBJECT}, "NDTP state callback R0=OBJECT"),
    0x0804A7AA: ({"r0":OBJECT}, "NDTP state selector R0=OBJECT"),
    0x0803DF0E: ({"r0":OBJECT}, "task callback R0=OBJECT"),
    0x0803DE8E: ({"r0":OBJECT}, "task callback R0=OBJECT"),
    0x0803DEC8: ({"r0":OBJECT}, "task callback R0=OBJECT"),
    0x08036588: ({"r0":OBJECT}, "task callback R0=OBJECT"),
    0x0804AC34: ({"r0":OBJECT}, "object callback R0=OBJECT"),
    0x0804AEFC: ({"r0":OBJECT}, "object callback R0=OBJECT"),
    0x0804AF54: ({"r0":OBJECT}, "object callback R0=OBJECT"),
    0x0804AF72: ({"r0":OBJECT}, "object callback R0=OBJECT"),
    0x08041678: ({"r0":OBJECT}, "main state callback R0=OBJECT"),
    0x08044FBA: ({"r0":OBJECT}, "main state callback R0=OBJECT"),
    0x08044FAA: ({"r0":OBJECT}, "main state callback R0=OBJECT"),
    0x0803DE8E: ({"r0":OBJECT}, "task-slot callback R0=OBJECT"),
    0x0803DF0E: ({"r0":OBJECT}, "task-slot callback R0=OBJECT"),
    0x08036588: ({"r0":OBJECT}, "task-slot callback R0=OBJECT"),
    0x0802E6E0: ({"r0":OBJECT}, "global callback target R0=NDTP object"),
    0x0802E6EC: ({"r0":OBJECT,"r1":0x200140B0}, "global callback target; R1=global context"),
    0x08048D08: ({"r0":OBJECT,"r1":0x200140B0}, "global callback target; R1=global context"),
    0x08048D1E: ({"r0":OBJECT}, "global callback target"),
    0x08034004: ({"r0":OBJECT}, "NDTP builder R0=OBJECT"),
}
for start, (initial,label) in seed_functions.items():
    scan_seed(start,initial,label)

# Walk known TBH case blocks while preserving the object register established by the owner.
for table_base,count,reg,label in (
    (0x0804D3C8,8,"r4","0x0804D190 TBH"),
    (0x0804E414,6,"r4","0x0804D190 TBH"),
    (0x08048DB4,32,"r5","0x08048D34 TBH"),
    (0x080498B6,10,"r5","0x08048D34 TBH"),
):
    for idx in range(count):
        off=mem.get(table_base+2*idx,0)|(mem.get(table_base+2*idx+1,0)<<8)
        target=table_base+2*off
        scan_seed(target,{reg:OBJECT},f"{label} case {idx}",max_count=180)

for a,ea,m,op,origin in sorted(candidates):
    lines.append(f"- store 0x{a:08X}: {m} {op}; effective range begins 0x{ea:08X}; pointer materialized at 0x{origin:08X}")
if not candidates: lines.append("- No computed store overlapping 0x20015496 found in local traces.")
lines += ["", "## Global local-trace writes to tracked NDTP object fields", ""]
for a,ea,m,op,origin in sorted(slot_candidates):
    lines.append(f"- 0x{a:08X}: {m} {op}; effective address 0x{ea:08X} (object+0x{ea-OBJECT:X}); materialization at 0x{origin:08X}")
if not slot_candidates:
    lines.append("- No writes to tracked object fields found in local materialization traces.")

lines += ["", "## Calls receiving NDTP object/interior pointers", ""]
for a,target,args,origin in sorted(call_candidates):
    def describe(v):
        if isinstance(v,int) and OBJECT <= v < OBJECT+0x1000:
            return f"object+0x{v-OBJECT:X} (0x{v:08X})"
        return str(v)
    target_text = f"0x{target:08X}" if target is not None else "indirect"
    lines.append(f"- 0x{a:08X} -> {target_text}; R0-R3=" + ", ".join(describe(v) for v in args) + f"; object materialized at 0x{origin:08X}")
if not call_candidates: lines.append("- none in local materialization traces.")

lines += ["", "## Seeded object-argument call inventory", ""]
for a,target,args,label in sorted(seed_calls):
    def describe_seed(v):
        if isinstance(v,int) and OBJECT <= v < OBJECT+0x1000:
            return f"object+0x{v-OBJECT:X} (0x{v:08X})"
        return str(v)
    target_text=f"0x{target:08X}" if target is not None else "indirect"
    lines.append(f"- 0x{a:08X} -> {target_text}; R0-R3=" + ", ".join(describe_seed(v) for v in args) + f"; seed={label}")
if not seed_calls: lines.append("- none")
lines.append("Stores into MSG field or task slot/cursor/callback fields from seeded paths:")
for a,ea,m,op,label in sorted(seed_stores | seed_slot_stores):
    lines.append(f"- 0x{a:08X}: {m} {op}; effective address 0x{ea:08X}; seed={label}")
if not seed_stores and not seed_slot_stores: lines.append("- none")

lines += ["","## Literal loads containing OBJECT/FIELD",""]
literal_hits=[]
for x in ins:
    if not x.id or not x.mnemonic.lower().startswith("ldr") or len(x.operands)<2 or x.operands[1].type!=ARM_OP_MEM: continue
    mo=x.operands[1].mem
    if rn(mo.base) not in ("pc","r15"): continue
    lit=((x.address+4)&~3)+mo.disp
    if all(a in mem for a in range(lit,lit+4)):
        v=sum(mem[lit+k]<<(8*k) for k in range(4))
        if v in (OBJECT,FIELD):
            literal_hits.append((x.address,lit,v,x.mnemonic,x.op_str))
for a,lit,v,m,op in literal_hits: lines.append(f"- 0x{a:08X}: {m} {op}; literal 0x{lit:08X}=0x{v:08X}")
if not literal_hits: lines.append("- none")

lines += ["","## Summary","",
          f"- Decoded instructions: {len(ins):,}",
          f"- OBJECT/FIELD materialization pairs scanned: {mat_count}",
          f"- Computed store candidates overlapping MSG byte: {len(candidates)}",
          f"- Direct +0x5DE operand sites: {len(direct)}",
          "- A missing candidate does not exclude generic memcpy/memset, DMA, indirect setters, or a pointer stored in RAM.",
          "- Firmware HEX was not modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; direct={len(direct)}; computed={len(candidates)}; materializations={mat_count}")
