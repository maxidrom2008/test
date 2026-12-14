#!/usr/bin/env python3
"""Focused Thumb call-site and disassembly report for the NDTP -> modem path."""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"transport-path-trace.md"
ih=IntelHex(str(HEX))
mem={a:ih[a] for a in ih.addresses()}
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS)
md.detail=True
md.skipdata=True

# Decode only contiguous initialized Flash spans; never bridge HEX holes.
addrs=sorted(a for a in mem if 0x08000000<=a<0x09000000)
runs=[]
if addrs:
    start=prev=addrs[0]
    for a in addrs[1:]:
        if a!=prev+1:
            if prev-start>=8:runs.append((start,prev+1))
            start=a
        prev=a
    if prev-start>=8:runs.append((start,prev+1))

insns=[]
for start,end in runs:
    insns.extend(md.disasm(bytes(mem[a] for a in range(start,end)),start))
insns.sort(key=lambda x:x.address)

targets={
    0x08033EF8:"NAVSCR QUERY formatter",
    0x08034004:"NDTP packet builder",
    0x08043710:"NDTP task/state handler",
    0x08044E24:"task-side transport helper",
    0x08020F0A:"lower-level helper called by task-side transport helper",
    0x0802D90C:"CRC helper called by NAVSCR formatter",
    0x0804E800:"modem TX/command dispatcher",
}
calls=[]
for ins in insns:
    if ins.id==0 or not ins.group(CS_GRP_CALL):
        continue
    for op in ins.operands:
        if op.type==ARM_OP_IMM:
            dst=op.imm & ~1
            if dst in targets:
                calls.append((ins.address,dst,ins.mnemonic+" "+ins.op_str))

lines=[
"# Focused NDTP-to-modem Thumb trace","",
f"- Input: {HEX.name}",
f"- Decoded {len(insns):,} Thumb instructions from {len(runs)} contiguous Flash ranges.",
"- This report lists direct immediate call edges only; indirect calls and runtime branch conditions require separate analysis.","",
"## Direct call sites to known path functions",""
]
for at,dst,txt in calls:
    lines.append(f"- 0x{at:08X} -> 0x{dst:08X} ({targets[dst]}): {txt}")
if not calls:lines.append("- no direct call sites recovered")

# Show focused windows around each known function, full builder/task spans,
# the CIPSEND command setup, and all direct callers of known targets.
windows=set()
for target in targets:
    windows.add((max(0x08000000,target-0x20),target+0x100,targets[target]+" entry"))
windows.update({
    (0x08034004,0x08034220,"NDTP builder full window (includes NAVSCR formatter call)"),
    (0x08043710,0x08043870,"NDTP task/state handler full window"),
    (0x08044E24,0x08044F30,"task-side transport helper and downstream calls"),
    (0x0804E300,0x0804E370,"CIPSEND command setup and modem TX call site"),
    (0x0804E800,0x0804E940,"modem TX/command dispatcher body"),
})
for at,dst,txt in calls:
    windows.add((max(0x08000000,at-0x30),at+0x30,f"call site to {targets[dst]}"))

lines += ["","## Focused disassembly windows",""]
for lo,hi,label in sorted(windows):
    lines.append(f"### {label}: 0x{lo:08X}..0x{hi:08X}")
    found=0
    for ins in insns:
        if lo<=ins.address<hi:
            if ins.id==0:lines.append(f"- 0x{ins.address:08X}: <embedded data>")
            else:lines.append(f"- 0x{ins.address:08X}: {ins.mnemonic} {ins.op_str}")
            found+=1
    if not found:lines.append("- no decoded instructions in this range")
    else:
        for ins in insns:
            if lo<=ins.address<hi and ins.id!=0 and ins.group(CS_GRP_CALL):
                dsts=[op.imm & ~1 for op in ins.operands if op.type==ARM_OP_IMM]
                for dst in dsts:
                    label=targets.get(dst,"unclassified direct target")
                    lines.append(f"  - CALL EDGE: 0x{ins.address:08X} -> 0x{dst:08X} ({label})")

lines += ["","## Nearby string references (raw printable strings)",""]
# Report printable NUL-terminated strings close to known modem/NDTP strings.
needles=(b"CIPSEND",b"CIPOPEN",b"NDTP TX",b"NDTP RX",b"TX: ")
for needle in needles:
    hits=[]
    raw=bytes(mem.get(a,0xFF) for a in range(min(addrs),max(addrs)+1))
    base=min(addrs)
    pos=0
    while True:
        pos=raw.find(needle,pos)
        if pos<0:break
        hits.append(base+pos);pos+=1
    for a in hits:
        lines.append(f"- {needle.decode('ascii')}: 0x{a:08X}")
    if not hits:lines.append(f"- {needle.decode('ascii')}: not found")

lines += ["","## Interpretation guardrails","",
          "- A direct BL edge proves a static call reference, not that the branch executes.",
          "- This report does not yet prove that the builder output buffer aliases the buffer passed to CIPSEND.",
          "- Record register arguments, buffer ownership, length propagation, queue operations, and indirect calls before concluding the handoff.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; {len(calls)} direct calls to the selected functions.")

# --- appended: empty-message diagnosis (runs check_empty_message.py and
# --- appends its report so the existing workflow artifact carries it)
import subprocess as _sp
import sys as _sys
_r = _sp.run([_sys.executable, str(ROOT / "check_empty_message.py")],
             capture_output=True, text=True)
print(_r.stdout)
if _r.stderr:
    print(_r.stderr, file=_sys.stderr)
try:
    _diag = (ROOT / "empty-message-report.md").read_text(encoding="utf-8")
    with open(OUT, "a", encoding="utf-8") as _f:
        _f.write("\n\n---\n\n" + _diag)
    print("Appended empty-message diagnosis to", OUT)
except FileNotFoundError:
    print("WARNING: empty-message-report.md was not produced")
