#!/usr/bin/env python3
"""Decode the callback descriptor tables passed to 0x0804E714."""
from pathlib import Path
from intelhex import IntelHex

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"ndtp-callback-tables.md"
TABLES=((0x0805E1C0,8),(0x0805E260,10),(0x0805E3B4,4))
ih=IntelHex(str(HEX))

def u32(a):
    return sum(ih[a+i]<<(8*i) for i in range(4))

lines=["# NDTP callback descriptor tables","",
       f"- Firmware: {HEX.name}",
       "- Tables are passed as R2 to 0x0804E714; R3 values at callers are 8, 10 and 4.",
       "- Function code indexes records using a 20-byte stride (index*5 words).",
       "- Word +0x08 is loaded and stored to NDTP object callback field +0x5C0.",
       "- All values below are read directly from the Intel HEX; no runtime memory is assumed.",""]
for base,count in TABLES:
    lines += [f"## Table 0x{base:08X} ({count} entries, {count*20} bytes)","",
              "| Index | +0x00 | +0x04 | +0x08 callback | +0x0C | +0x10 |",
              "|---:|---:|---:|---:|---:|---:|"]
    for i in range(count):
        a=base+i*20
        vals=[u32(a+j*4) for j in range(5)]
        def fmt(v):
            if v==0:return "0x00000000"
            if 0x08000000<= (v&~1) < 0x09000000:
                return f"0x{v:08X} (code 0x{v&~1:08X})"
            return f"0x{v:08X}"
        lines.append("| "+str(i)+" | "+" | ".join(fmt(v) for v in vals)+" |")
    lines.append("")
lines += ["## Callback targets from word +0x08",""]
seen=set()
for base,count in TABLES:
    for i in range(count):
        v=u32(base+i*20+8)
        if v and 0x08000000<=(v&~1)<0x09000000:
            t=v&~1
            if t not in seen:
                seen.add(t);lines.append(f"- 0x{v:08X} -> code entry 0x{t:08X}")
if not seen:lines.append("- no nonzero code pointers found")
lines += ["","## Interpretation limits","",
          "- A nonzero word in +0x08 is the pointer installed at object+0x5C0 for the selected table index.",
          "- The selected index depends on the state-machine path and runtime return values; this report lists all candidates, not the active one.",
          "- Callback targets must be traced to determine whether they populate MSG byte 0x20015496.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; decoded {sum(n for _,n in TABLES)} records")
