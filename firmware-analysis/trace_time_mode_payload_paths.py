#!/usr/bin/env python3
"""Focused TIME-mode to NDTP payload path trace; conservative static evidence only."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "time-mode-payload-paths.md"
TARGETS = {
    0x08039B5C: "RTC change detector (alternate mode gate)",
    0x08039F84: "TIME mode >= 4 predicate",
    0x08039FA0: "TIME mode bit-mask predicate",
    0x0804F492: "NMEA callback/event gate",
    0x0804CE9C: "NDTP modem-time branch caller",
    0x0804DDE8: "NDTP modem-time branch caller",
    0x0804DE52: "NDTP modem-time branch caller",
    0x08034004: "NDTP packet builder",
    0x08043710: "NDTP task handler / builder gate",
    0x0804E2F0: "NDTP send-descriptor owner",
}
WINDOWS = [
    (0x08039B40, 0x08039C10, "RTC detector and TIME gate"),
    (0x08039F70, 0x08039FC0, "TIME predicates"),
    (0x0804F470, 0x0804F510, "NMEA callback gate"),
    (0x0804CE70, 0x0804CF40, "NDTP modem-time branch"),
    (0x0804DDC0, 0x0804DE90, "NDTP modem-time branch"),
    (0x08033FE0, 0x080341B0, "NDTP packet builder"),
    (0x080436E0, 0x08043810, "NDTP task handler"),
    (0x0804E2D0, 0x0804E350, "NDTP send descriptor and CIPSEND"),
]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = True
ih = IntelHex(str(HEX))

def read(a, n):
    return bytes(ih[x] for x in range(a, a+n))
def fmt(x):
    return f"0x{x.address:08X}: {x.mnemonic} {x.op_str}"
def target(x):
    if not x.id or x.mnemonic in (".byte", ".word", ".hword"): return None
    if not x.group(CS_GRP_CALL): return None
    for o in x.operands:
        if o.type == ARM_OP_IMM: return o.imm & ~1
    return None

# Decode contiguous flash and build direct-call xrefs.
flash = sorted(a for a in ih.addresses() if 0x08000000 <= a < 0x09000000)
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
    all_ins.extend(md.disasm(read(lo,hi-lo),lo))
refs={a:[] for a in TARGETS}
for x in all_ins:
    dst=target(x)
    if dst in refs: refs[dst].append(x)

L = [
 "# TIME mode to NDTP payload path trace", "",
 f"- Firmware: {HEX.name}",
 f"- Global linear decode: {len(all_ins):,} Thumb instructions.",
 "- TIME mode byte is 0x2001404E (config+0x3D6).",
 "- This report compares event-routing gates, NDTP builder/task gate, and send descriptor setup.",
 "- A static call/reference does not prove a branch executed on the device or that bytes reached the server.", "",
 "## Direct callsites to target functions", ""
]
for a,label in TARGETS.items():
    L += [f"### {a:#010x} — {label}", ""]
    L += [f"- {fmt(x)}" for x in refs[a]] or ["- No direct callsite found."]
    L.append("")
L += ["## Forced focused disassembly windows", ""]
for lo,hi,label in WINDOWS:
    L += [f"### {label}: {lo:#010x}..{hi:#010x}", ""]
    try: xs=list(md.disasm(read(lo,hi-lo),lo))
    except Exception as e:
        L.append(f"- Decode error: {e}")
        continue
    for x in xs:
        if not x.id or x.mnemonic in (".byte", ".word", ".hword"):
            L.append("- "+fmt(x)); continue
        dst=target(x)
        suf=f" ; BL -> {dst:#010x}" if dst is not None else ""
        for o in x.operands:
            if o.type == ARM_OP_MEM and o.mem.disp in (0x3D6,0x1B8,0x1BA,0x1A4,0x1A8):
                suf += f" ; field displacement +0x{o.mem.disp:X}"
        L.append("- "+fmt(x)+suf)
    L.append("")
L += [
 "## Questions to resolve from this trace", "",
 "- Does TIME mode select only the event source, or does it also reach a branch that changes the NDTP builder's source fields/format?",
 "- Does the task handler reach builder 0x08034004 in each mode, or is it separately blocked by bin != 2 / task state?",
 "- Does builder output length at object+0x1B8 become zero, or does a nonzero length point to a cleared/invalid buffer?",
 "- Does owner 0x0804E2F0 register that exact builder buffer at object+0x1BA and pass the same length to CIPSEND?",
 "- The known descriptor write is strd r1,r2,[r4,#0x1A4] at 0x0804E308; CIPSEND length is read from [r4,#0x1A8] at 0x0804E320. This trace does not infer UART completion.",
 "",
 "## Evidence limits", "",
 "- Modes 0/3 using the NMEA event-mask path and modes 1/2/4..7 using the RTC pending-event path are prior static findings.",
 "- User observation: modes 0/3 produce nonempty but server-undecodable payloads; modes 1/2/4..7 produce empty payloads.",
 "- The two observations are kept separate from static conclusions. No firmware HEX is modified.", ""
]
OUT.write_text("\n".join(L), encoding="utf-8")
print(f"Wrote {OUT}; decoded={len(all_ins)}; target_functions={len(TARGETS)}; windows={len(WINDOWS)}")
