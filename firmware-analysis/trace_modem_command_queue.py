#!/usr/bin/env python3
"""Trace modem command formatting/queue helpers and candidate UART TX consumers."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM, ARM_OP_MEM

ROOT = Path("firmware-analysis")
HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
OUT = ROOT / "modem-command-queue-trace.md"
TARGETS = {
    0x0804E800: "AT command dispatcher (CIPSEND call target)",
    0x08047ACC: "format command into staging buffer",
    0x0804E87C: "enqueue formatted command",
    0x0804729C: "queue helper called by enqueue wrapper",
    0x08047238: "ring-buffer helper",
    0x08040DD8: "diagnostic/log helper",
    0x08055D74: "candidate modem/UART state helper",
    0x08055C9E: "candidate modem/UART lower-level helper",
    0x08051120: "candidate modem/UART helper",
}
ANCHORS = sorted(TARGETS)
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

def target(x):
    if not x.group(CS_GRP_CALL): return None
    for o in x.operands:
        if o.type == ARM_OP_IMM: return o.imm & ~1
    return None

def window(at, radius=18):
    i = by.get(at)
    if i is None: return []
    return ins[max(0, i-radius):min(len(ins), i+radius+1)]

calls = {a: [] for a in TARGETS}
for x in ins:
    if not x.id: continue
    dst = target(x)
    if dst in calls: calls[dst].append(x)

L = [
    "# Modem command formatting and queue trace", "",
    f"- Firmware: {HEX.name}",
    f"- Decoded {len(ins):,} Thumb instructions from {len(runs)} contiguous Flash ranges.",
    "- This trace follows the CIPSEND command-formatting/enqueue chain and inventories direct callers of selected helpers.",
    "- A helper's name is descriptive only; UART/DMA transfer is not claimed unless its instructions prove it.", "",
    "## Direct call-site inventory", ""
]
for addr, label in TARGETS.items():
    L.append(f"### {addr:#010x} — {label}")
    if not calls[addr]:
        L.append("- No direct BL callsites found in decoded ranges.")
    for x in calls[addr]:
        L.append(f"- {fmt(x)}")
    L.append("")
L += ["## Target and call-site disassembly windows", ""]
for addr, label in TARGETS.items():
    L.append(f"### {addr:#010x} — {label} (target window)")
    if addr not in by:
        L.append("- Target not decoded.")
    else:
        for x in window(addr, 28):
            dst = target(x)
            suffix = f"  ; direct call -> 0x{dst:08X}" if dst is not None else ""
            L.append("- " + fmt(x) + suffix)
    L.append("")
    for call in calls[addr][:8]:
        L.append(f"#### Caller window around {call.address:#010x}")
        for x in window(call.address, 10):
            dst = target(x)
            suffix = f"  ; direct call -> 0x{dst:08X}" if dst is not None else ""
            L.append("- " + fmt(x) + suffix)
        L.append("")

L += [
    "## Memory-mapped I/O references in selected target windows", "",
    "The following are literal memory operands in the focused windows only; peripheral identity still needs reference-manual mapping.", ""
]
for addr, label in TARGETS.items():
    found = []
    for x in window(addr, 28):
        for o in x.operands:
            if o.type == ARM_OP_MEM and 0x40000000 <= o.mem.base <= 0x5FFFFFFF:
                found.append(fmt(x))
                break
    if found:
        L.append(f"### {addr:#010x}")
        L.extend("- " + s for s in found)
        L.append("")
    else:
        L.append(f"- {addr:#010x}: no direct 0x4xxxxxxx–0x5xxxxxxx base-register memory operands in the focused window.")

L += [
    "## Conclusions / limits", "",
    "- The NDTP owner path calls 0x0804E800 with the CIPSEND format string and channel/length arguments. The dispatcher formats an AT command into a staging buffer and passes that command to a queue helper.",
    "- This is the AT-command path, not by itself the raw payload path. A separate prompt-driven path must consume the NDTP descriptor and enqueue exactly the payload bytes.",
    "- Direct BL xrefs do not include indirect callbacks or DMA descriptors. No runtime execution, UART completion, or server receipt is inferred.",
    "- Original HEX is read-only; no firmware bytes are modified.", ""
]
OUT.write_text("\n".join(L), encoding="utf-8")
print(f"Wrote {OUT}; decoded={len(ins)}; target callsite counts=" +
      ", ".join(f"{a:#x}:{len(calls[a])}" for a in TARGETS))
