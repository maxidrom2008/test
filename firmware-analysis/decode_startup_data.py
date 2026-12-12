#!/usr/bin/env python3
"""Reproduce the exact Thumb startup decompressor loop for the initialized RAM block."""
from pathlib import Path
from intelhex import IntelHex

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"startup-data-decode.md"
ih=IntelHex(str(HEX))

def u32(a):
    return sum(ih[a+i]<<(8*i) for i in range(4))

src=u32(0x0800EED4)
dst=u32(0x0800EED8)
length=u32(0x0800EEDC)
entry=u32(0x0800EEE0)
if dst!=0x20000000 or length!=0x430 or (entry&~1)!=0x080001E8:
    raise RuntimeError(f"Unexpected startup descriptor: src={src:08X} dst={dst:08X} len={length:X} entry={entry:08X}")

# Direct transcription of the Thumb routine at 0x080001E8:
# - literal run: low 3 bits (or following byte), then SUBS #1
# - high run: high nibble (or following byte)
# - bit 3 selects back-reference (offset byte, ADD #2) or zero fill
# - BPL loops are modelled with signed decrement semantics.
p=src
out=bytearray()
steps=0
end=dst+length
while dst+len(out)<end:
    steps+=1
    if steps>10000:
        raise RuntimeError("startup decompressor command limit exceeded")
    ctrl=ih[p]; p+=1
    r4=ctrl&7
    if r4==0:
        r4=ih[p]; p+=1
    r5=ctrl>>4
    if r5==0:
        r5=ih[p]; p+=1

    r4=(r4-1)&0xFFFFFFFF
    while r4!=0:
        out.append(ih[p]); p+=1
        r4=(r4-1)&0xFFFFFFFF

    if ctrl&8:
        offset=ih[p]; p+=1
        r5+=2
        ref=len(out)-offset
        while True:
            r5-=1
            if r5<0: break
            if ref<0 or ref>=len(out):
                raise RuntimeError(f"invalid back-reference at command {steps}")
            out.append(out[ref])
            ref+=1
    else:
        while True:
            r5-=1
            if r5<0: break
            out.append(0)

if len(out)!=length:
    raise RuntimeError(f"decompressor wrote {len(out)} bytes, expected {length}")

FLASH_TABLE=0x0805C144
rows=[]
equal=0
for i in range(28):
    off=0xF0+i*4
    rp=int.from_bytes(out[off:off+4],"little")
    fp=u32(FLASH_TABLE+i*16+8)
    match=rp==fp
    equal+=match
    text=""
    if 0x08000000<=rp<0x09000000:
        raw=bytearray()
        for j in range(256):
            b=ih[rp+j]
            if b==0: break
            raw.append(b)
        else:
            raise RuntimeError(f"Flash pointer 0x{rp:08X} is not NUL-terminated within 256 bytes")
        text=raw.decode("utf-8","replace")
    rows.append((i+1,0x200000F0+i*4,rp,fp,match,text))

lines=[
"# Startup .data image: exact Thumb decompressor reconstruction","",
f"- Descriptor source: 0x{src:08X}",
f"- Destination: 0x{dst:08X}",
f"- Output length: 0x{length:X} ({length} bytes)",
f"- Decompressor entry: 0x{entry:08X}",
f"- Compressed bytes consumed: {p-src}",
f"- Decoder commands: {steps}",
f"- Decompressed bytes: {len(out)}",
"",
"## NAVSCR RAM table vs Flash table +8 pointer field","",
f"Exact pointer matches: {equal}/28",
"",
"| Code | RAM slot | Decompressed RAM value | Flash +8 value | Match | Flash text |",
"|---:|---:|---:|---:|:---:|---|"
]
for code,slot,rp,fp,match,text in rows:
    lines.append(f"| {code} | 0x{slot:08X} | 0x{rp:08X} | 0x{fp:08X} | {'yes' if match else 'NO'} | {text.replace('|','/')} |")

lines += ["","## First 0x180 bytes of initialized RAM image","",
          "Words are little-endian; this includes the proposed NAVSCR array and neighboring global objects.",""]
for off in range(0,0x180,16):
    chunk=out[off:off+16]
    words=[int.from_bytes(chunk[i:i+4],"little") for i in range(0,16,4)]
    lines.append(f"- RAM 0x{dst+off:08X}: "+" ".join(f"{w:08X}" for w in words))
lines += ["","## Interpretation","",
          "- This is a direct reconstruction of the startup Thumb routine, not a heuristic scan.",
          "- The RAM table contents are compared with the 28 Flash records' +8 pointer fields.",
          "- Later runtime writes are not emulated; the callback cross-references are documented separately.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; {equal}/28 initial RAM pointers match the Flash table.")
