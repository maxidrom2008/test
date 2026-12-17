#!/usr/bin/env python3
"""Trace candidate consumers of NDTP send descriptor fields without assuming object identity."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "send-descriptor-consumers.md"
FIELDS = {0x1A4: "candidate data pointer", 0x1A8: "candidate length", 0x1AC: "candidate cursor/alternate length"}
ANCHORS = [0x0802D4BE, 0x0802D4CC, 0x0802D50A, 0x0802D512,
           0x0802D522, 0x0802D54E, 0x0802D552, 0x0802D558, 0x0802D55E,
           0x08049242, 0x0804924C, 0x08049250, 0x08049262,
           0x0804966C, 0x08049674, 0x08049678,
           0x0804B14A, 0x0804B14E, 0x0804D370,
           0x0804E308, 0x0804E320]
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = True
ih = IntelHex(str(HEX))
mem = {a: ih[a] for a in ih.addresses()}
flash = sorted(a for a in mem if 0x08000000 <= a < 0x09000000)
runs = []
if flash:
    lo = prev = flash[0]
    for a in flash[1:]:
        if a != prev + 1:
            if prev - lo >= 8: runs.append((lo, prev + 1))
            lo = a
        prev = a
    if prev - lo >= 8: runs.append((lo, prev + 1))
ins = []
for lo, hi in runs:
    ins.extend(md.disasm(bytes(mem[a] for a in range(lo, hi)), lo))
ins.sort(key=lambda x: x.address)
by = {x.address: i for i, x in enumerate(ins) if x.id}

def fmt(x):
    return f"0x{x.address:08X}: {x.mnemonic} {x.op_str}"

def nearest_anchor_window(at, radius=18):
    i = by.get(at)
    if i is None: return []
    return ins[max(0, i-radius):min(len(ins), i+radius+1)]

def direct_target(x):
    if not x.group(CS_GRP_CALL): return None
    for o in x.operands:
        if o.type == ARM_OP_IMM: return o.imm & ~1
    return None

hits = []
for x in ins:
    if not x.id: continue
    for o in x.operands:
        if o.type == ARM_OP_MEM and o.mem.disp in FIELDS:
            hits.append((x, o.mem.disp, "WRITE" if x.mnemonic.lower().startswith(("str", "stm")) else "READ" if x.mnemonic.lower().startswith(("ldr", "ldm")) else "ACCESS"))

L = ["# NDTP send-descriptor consumer candidates", "",
     f"- Firmware: {HEX.name}",
     f"- Decoded {len(ins):,} Thumb instructions from {len(runs)} contiguous Flash ranges.",
     "- Offsets +0x1A4/+0x1A8/+0x1AC are scanned globally. They are NOT assumed to belong to the NDTP object unless register/base provenance confirms it.",
     "- Static instruction references do not establish runtime execution or UART completion.", "",
     "## Global field-reference inventory", ""]
for x, off, kind in hits:
    L.append(f"- {fmt(x)} — {kind} {FIELDS[off]} (+0x{off:X})")
L += ["", "## Focused instruction windows", ""]
for at in ANCHORS:
    if at not in by:
        L.append(f"### 0x{at:08X}\n- Address not decoded.\n")
        continue
    L.append(f"### Around {at:#010x}")
    for x in nearest_anchor_window(at):
        suffix = ""
        dst = direct_target(x)
        if dst is not None: suffix = f"  ; direct call -> 0x{dst:08X}"
        L.append("- " + fmt(x) + suffix)
    L.append("")
L += ["## Interpretation", "",
      "- A read of +0x1A4 or +0x1A8 is only a candidate consumer until the base register is shown to be the same object whose descriptor is written at 0x0804E308.",
      "- The descriptor write at 0x0804E308 is in the NDTP owner path; similarly numbered fields elsewhere may be unrelated structures.",
      "- To prove the final transport, follow the proven object pointer through the modem prompt/queue handler to the UART/DMA transmit routine and verify the source pointer and byte count.",
      "- No HEX bytes are modified.", ""]
OUT.write_text("\n".join(L), encoding="utf-8")
print(f"Wrote {OUT}; total offset refs={len(hits)}; anchors={len(ANCHORS)}")
