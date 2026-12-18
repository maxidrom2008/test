#!/usr/bin/env python3
"""Force-decode modem parser and candidate TX helpers around exact entry points."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "modem-parser-and-tx-candidates.md"
# Exact entry points/call sites implicated by the previous trace.
TARGETS = {
    0x0804E668: "modem response/state-machine candidate",
    0x0804E8A0: "modem response/event handler candidate",
    0x08051120: "pre-command hook called by AT dispatcher",
    0x08055D74: "modem state helper",
    0x08055C9E: "lower-level I/O candidate",
    0x08055EA0: "caller of lower-level I/O candidate",
    0x080563C0: "caller of lower-level I/O candidate",
    0x08056478: "caller of lower-level I/O candidate",
    0x08058AA6: "caller of lower-level I/O candidate",
}
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = True
ih = IntelHex(str(HEX))
def read(addr, n):
    return bytes(ih[a] for a in range(addr, addr+n))
def fmt(x):
    return f"0x{x.address:08X}: {x.mnemonic} {x.op_str}"
def call_target(x):
    # Capstone SKIPDATA pseudo-instructions have no operand/group metadata.
    if x.id == 0 or x.mnemonic in (".byte", ".word", ".hword"): return None
    if not x.group(CS_GRP_CALL): return None
    for op in x.operands:
        if op.type == ARM_OP_IMM: return op.imm & ~1
    return None

# Build one global decode for direct xrefs.
mem = {a: ih[a] for a in ih.addresses()}
flash = sorted(a for a in mem if 0x08000000 <= a < 0x09000000)
runs=[]
if flash:
    lo=prev=flash[0]
    for a in flash[1:]:
        if a != prev+1:
            if prev-lo >= 8: runs.append((lo,prev+1))
            lo=a
        prev=a
    if prev-lo >= 8: runs.append((lo,prev+1))
all_ins=[]
for lo,hi in runs:
    all_ins.extend(md.disasm(bytes(mem[a] for a in range(lo,hi)),lo))
all_ins.sort(key=lambda x:x.address)
refs={a:[] for a in TARGETS}
for x in all_ins:
    dst=call_target(x)
    if dst in refs: refs[dst].append(x)

L=["# Modem parser and TX candidate trace","",f"- Firmware: {HEX.name}",
   f"- Global decode: {len(all_ins):,} Thumb instructions.",
   "- Each target is also force-decoded from its exact address to avoid gaps in the global linear sweep.",
   "- Direct call references are static xrefs; indirect dispatch and runtime execution remain separate questions.",""]
for addr,label in TARGETS.items():
    L += [f"## {addr:#010x} — {label}","",
          "### Direct callsites",""]
    L += [f"- {fmt(x)}" for x in refs[addr]] or ["- No direct callsites found."]
    L += ["","### Forced decode (first 0x100 bytes)",""]
    try:
        xs=list(md.disasm(read(addr,0x100),addr))
    except Exception as e:
        xs=[]
        L.append(f"- Decode/read error: {e}")
    for x in xs:
        # SKIPDATA pseudo-instructions have no operand metadata.
        if x.id == 0 or x.mnemonic in (".byte", ".word", ".hword"):
            L.append("- "+fmt(x))
            continue
        dst=call_target(x)
        suffix=f"  ; BL -> {dst:#010x}" if dst is not None else ""
        mm=[o.mem for o in x.operands if o.type==ARM_OP_MEM and 0x40000000 <= o.mem.base <= 0x5fffffff]
        if mm: suffix += "  ; peripheral-base memory operand"
        L.append("- "+fmt(x)+suffix)
    L.append("")
    for call in refs[addr]:
        lo=max(0,call.address-0x20)
        L += [f"### Caller context {call.address:#010x}",""]
        try: cx=list(md.disasm(read(lo,0x50),lo))
        except Exception: cx=[]
        L += ["- "+fmt(x) for x in cx]
        L.append("")
L += ["## String markers relevant to modem response handling","",
      "The CIPSEND command is known to be emitted by the AT command dispatcher. This analyzer deliberately does not infer a prompt handler merely from the byte value '>'. Inspect the decoded parser/state handlers and their call graph before assigning that role.","",
      "- CIPSEND string: 0x08062010 (previous trace).",
      "- SEND OK: 0x080619DB (previous trace).",
      "- SEND FAIL: 0x080619FF (previous trace).","",
      "## Evidence limits","",
      "- A function name/role is not assigned from address alone.",
      "- A helper is considered a UART/DMA transmit path only if its data pointer/length flow reaches a mapped UART data register or DMA configuration.",
      "- No runtime branch execution, transmission completion, or server receipt is claimed.",
      "- Original HEX is read-only.",""]
OUT.write_text("\n".join(L),encoding="utf-8")
print(f"Wrote {OUT}; targets={len(TARGETS)}")
