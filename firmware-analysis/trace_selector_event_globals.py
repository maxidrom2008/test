#!/usr/bin/env python3
"""Find constant-provenance reads/writes to selector and event globals."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
from capstone.arm import ARM_OP_IMM, ARM_OP_REG, ARM_OP_MEM

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"selector-event-global-xrefs.md"
TARGETS={
 "NDTP message selector":0x20014960,
 "RECEIVE/sentinel-30 flag":0x20017A68,
 "EFD1/sentinel-31 flag":0x2001EFD1,
 "RTC event flag":0x2001E274,
 "RTC/NMEA validity flag":0x2001E273,
 "RTC validity halfword":0x2001E272,
 "NMEA GGA/RMC callback mask":0x20017920,
 "GNSS event state":0x20017888,
 "RTC parsed time field":0x2001E278,
 "TIME mode":0x2001404E,
 "SEL config mode":0x20013E6E,
 "selector source":0x20002C51,
 "descriptor dispatch active pointer":0x20002C0C,
 "descriptor callback table slot 0":0x20002C70,
 "descriptor callback table slot 1":0x20002C74,
 "descriptor callback table slot 2":0x20002C78,
 "descriptor callback table slot 3":0x20002C7C,
 "descriptor callback copy slot 0":0x20002C80,
 "descriptor callback copy slot 1":0x20002C84,
 "descriptor callback copy slot 2":0x20002C88,
 "descriptor callback copy slot 3":0x20002C8C,
 "descriptor dispatch pending flag":0x20000168,
 "descriptor dispatch state byte":0x20000160,
 "descriptor dispatch state companion":0x20000161,
 "descriptor dispatch pointer field":0x20000164,
 "descriptor dispatch table byte":0x20000169,
 "descriptor dispatch index field":0x2000016D,
 "descriptor dispatch auxiliary byte":0x2000016F,
 "event owner pointer":0x20014E98,
 "GGA/RMC comparison field":0x20014E78,
 "event context first word":0x2001DF58,
 "GSA context field +4":0x20014EAC,
 "GSA context field +0xC":0x20014EB4,
 "time-update enable flag":0x20015CAD,
 "GGA parser status flag":0x2001792C,
 "NDTP state 1->2 readiness gate":0x20017A53,
 "NDTP state 0->4 readiness gate":0x2002614D,
 "NDTP global state handler pointer":0x2001F128,
 "NDTP global timer field +4":0x2001F12C,
 "NDTP global state counter +2":0x2001F12A,
 "NDTP global timer field +0x48":0x2001F170,
 "callback setter dispatch pointer":0x200160D0,
 "global modem callback slot +0x5B8":0x20014668,
 "global modem callback slot +0x5C0":0x20014670,
 "NDTP object type +0x65":0x20014F1D,
 "NDTP object timeout marker +0x178":0x20015030,
 "NDTP object state selector +0x1A0":0x20015058,
 "NDTP object state +0x5BA":0x20015472,
 "NDTP object state +0x5BC":0x20015474,
 "NDTP object response buffer +0x668":0x20015520,
 "ic config enable flag":0x20013C96,
 "EFD1 callback trigger bit":0x20013C8D,
 "task callback enable slot 8":0x20014020,
 "task callback enable slot 9":0x20014021,
 "task callback period/config":0x20014025,
 "NDTP callback install mode companion":0x20013E6F,
 "RING guard status slot 0":0x20013F78,
 "RING guard status slot 1":0x20013F88,
 "RING guard status slot 2":0x20013F98,
 "task table base":0x20000354,
 "task slot 8 periodic callback":0x20000440,
 "task slot 8 event callback":0x2000044C,
 "task slot 9 periodic callback":0x2000045C,
 "task slot 9 event callback":0x20000468,
 "task slot 0 field +0xc":0x20000360,
 "task slot 0 field +0x10":0x20000364,
 "task slot 0 field +0x14":0x20000368,
 "task slot 0 field +0x18":0x2000036C,
 "task slot 1 field +0xc":0x2000037C,
 "task slot 1 field +0x10":0x20000380,
 "task slot 1 field +0x14":0x20000384,
 "task slot 1 field +0x18":0x20000388,
 "task slot 2 field +0xc":0x20000398,
 "task slot 2 field +0x10":0x2000039C,
 "task slot 2 field +0x14":0x200003A0,
 "task slot 2 field +0x18":0x200003A4,
 "task slot 3 field +0xc":0x200003B4,
 "task slot 3 field +0x10":0x200003B8,
 "task slot 3 field +0x14":0x200003BC,
 "task slot 3 field +0x18":0x200003C0,
 "task slot 4 field +0xc":0x200003D0,
 "task slot 4 field +0x10":0x200003D4,
 "task slot 4 field +0x14":0x200003D8,
 "task slot 4 field +0x18":0x200003DC,
 "task slot 5 field +0xc":0x200003EC,
 "task slot 5 field +0x10":0x200003F0,
 "task slot 5 field +0x14":0x200003F4,
 "task slot 5 field +0x18":0x200003F8,
 "task slot 6 field +0xc":0x20000408,
 "task slot 6 field +0x10":0x2000040C,
 "task slot 6 field +0x14":0x20000410,
 "task slot 6 field +0x18":0x20000414,
 "task slot 7 field +0xc":0x20000424,
 "task slot 7 field +0x10":0x20000428,
 "task slot 7 field +0x14":0x2000042C,
 "task slot 7 field +0x18":0x20000430,
 "task slot 8 field +0xc":0x20000440,
 "task slot 8 field +0x10":0x20000444,
 "task slot 8 field +0x14":0x20000448,
 "task slot 8 field +0x18":0x2000044C,
 "task slot 9 field +0xc":0x2000045C,
 "task slot 9 field +0x10":0x20000460,
 "task slot 9 field +0x14":0x20000464,
 "task slot 9 field +0x18":0x20000468,
 "task slot 10 field +0xc":0x20000478,
 "task slot 10 field +0x10":0x2000047C,
 "task slot 10 field +0x14":0x20000480,
 "task slot 10 field +0x18":0x20000484,
 "task slot 11 field +0xc":0x20000494,
 "task slot 11 field +0x10":0x20000498,
 "task slot 11 field +0x14":0x2000049C,
 "task slot 11 field +0x18":0x200004A0,
 "task slot 12 field +0xc":0x200004B0,
 "task slot 12 field +0x10":0x200004B4,
 "task slot 12 field +0x14":0x200004B8,
 "task slot 12 field +0x18":0x200004BC,
 "task slot 13 field +0xc":0x200004CC,
 "task slot 13 field +0x10":0x200004D0,
 "task slot 13 field +0x14":0x200004D4,
 "task slot 13 field +0x18":0x200004D8,
 "task slot 14 field +0xc":0x200004E8,
 "task slot 14 field +0x10":0x200004EC,
 "task slot 14 field +0x14":0x200004F0,
 "task slot 14 field +0x18":0x200004F4,
 "task slot 15 field +0xc":0x20000504,
 "task slot 15 field +0x10":0x20000508,
 "task slot 15 field +0x14":0x2000050C,
 "task slot 15 field +0x18":0x20000510,
}
ih=IntelHex(str(HEX)); mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True; md.skipdata=True
addrs=sorted(a for a in mem if 0x08000000<=a<0x09000000)
runs=[]
if addrs:
 lo=prev=addrs[0]
 for a in addrs[1:]:
  if a!=prev+1:
   if prev-lo>=8:runs.append((lo,prev+1))
   lo=a
  prev=a
 if prev-lo>=8:runs.append((lo,prev+1))
ins=[]
for lo,hi in runs: ins.extend(md.disasm(bytes(mem[a] for a in range(lo,hi)),lo))
ins.sort(key=lambda x:x.address)

def read_word(a):
 if all(k in mem for k in range(a,a+4)):
  return sum(mem[a+i]<<(8*i) for i in range(4))
 return None

def reg_write(x,regs):
 ops=x.operands
 if not ops or ops[0].type!=ARM_OP_REG:return
 d=ops[0].reg; m=x.mnemonic.lower()
 if len(ops)>=2 and ops[1].type==ARM_OP_IMM:
  v=ops[1].imm&0xFFFFFFFF
  if m=="movw":regs[d]=v&0xffff;return
  if m=="movt" and d in regs:regs[d]=((v&0xffff)<<16)|(regs[d]&0xffff);return
  if m in ("mov","movs","adr"):regs[d]=v;return
 if len(ops)>=2 and ops[1].type==ARM_OP_REG:
  s=ops[1].reg
  if m in ("mov","movs") and s in regs:regs[d]=regs[s];return
  if m.startswith(("add","sub")) and s in regs and len(ops)>=3:
   b=None
   if ops[2].type==ARM_OP_IMM:b=ops[2].imm
   elif ops[2].type==ARM_OP_REG and ops[2].reg in regs:
    b=regs[ops[2].reg]
    if ops[2].shift.type:b=(b<<ops[2].shift.value)&0xffffffff
   if b is not None:
    regs[d]=(regs[s]+(b if m.startswith("add") else -b))&0xffffffff;return
 if len(ops)>=2 and ops[1].type==ARM_OP_MEM and m.startswith("ldr"):
  base=ops[1].mem.base
  if md.reg_name(base).lower() in ("pc","r15"):
   lit=((x.address+4)&~3)+ops[1].mem.disp
   v=read_word(lit)
   if v is not None:regs[d]=v;return
 regs.pop(d,None)

events={name:[] for name in TARGETS}
regs={}; prev=None
for x in ins:
 if not x.id:
  regs.clear();prev=None;continue
 if prev is not None and x.address!=prev:regs.clear()
 prev=x.address+x.size
 m=x.mnemonic.lower()
 for o in x.operands:
  if o.type!=ARM_OP_MEM or o.mem.base not in regs:continue
  base=regs[o.mem.base]
  idx=regs.get(o.mem.index,0) if o.mem.index else 0
  if o.mem.index and o.mem.index not in regs:continue
  scale=o.mem.scale if o.mem.scale else 1
  ea=(base+o.mem.disp+idx*scale)&0xffffffff
  for name,target in TARGETS.items():
   if ea==target:
    kind="WRITE" if m.startswith(("str","stm")) else "READ" if m.startswith("ldr") else "ACCESS"
    events[name].append((x.address,kind,x.mnemonic,x.op_str,base,o.mem.disp))
 reg_write(x,regs)

lines=["# Selector and event global XREFs","",f"- Firmware: {HEX.name}",
       f"- Decoded Thumb instructions: {len(ins):,}; Flash ranges: {len(runs)}.",
       "- Linear constant-provenance scan, including MOVW/MOVT, MOV, ADD/SUB immediate/register and PC-literal LDR.",
       "- Candidate static accesses only; conditional execution and runtime ordering are not inferred.",""]
for name,target in TARGETS.items():
 rows=events[name]
 lines += [f"## {name} — 0x{target:08X}",""]
 if rows:
  lines += ["| Instruction | Type | Operation | Proven base | Displacement |","|---:|---|---|---:|---:|"]
  for a,k,m,op,b,d in rows:
   lines.append(f"| 0x{a:08X} | {k} | {m} {op} | 0x{b:08X} | {d:+#x} |")
 else:lines.append("- No access with a constant-proven base found.")
 writes=[r for r in rows if r[1]=="WRITE"]; reads=[r for r in rows if r[1]=="READ"]
 lines += ["",f"- Writes: {len(writes)}; reads: {len(reads)}; other: {len(rows)-len(writes)-len(reads)}.",""]
lines += ["## Limits","",
 "- This scan does not follow mutable pointers, arbitrary computed aliases, DMA descriptors or interprocedural arguments.",
 "- No hit does not prove a global is never accessed; use CFG and owner-specific traces for the remaining indirect paths.",
 "- No firmware bytes are modified."]
OUT.write_text("\\n".join(lines)+"\\n",encoding="utf-8")
print("Wrote",OUT,"targets",len(TARGETS),"accesses",sum(map(len,events.values())))
