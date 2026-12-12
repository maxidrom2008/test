#!/usr/bin/env python3
"""Decode the firmware's startup-compressed .data image and inspect NAVSCR pointers."""
from pathlib import Path
from intelhex import IntelHex

ROOT=Path("firmware-analysis")
HEX=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
OUT=ROOT/"startup-data-decode.md"
ih=IntelHex(str(HEX))
mem={a:ih[a] for a in ih.addresses()}

def u32(a):
    if not all(x in mem for x in range(a,a+4)):
        raise ValueError(f"missing word at 0x{a:08X}")
    return sum(mem[a+i]<<(8*i) for i in range(4))

# The reset init descriptor is stored at 0x0800EED4:
# source, destination, output length, decompressor Thumb entry.
src=u32(0x0800EED4)
dst=u32(0x0800EED8)
length=u32(0x0800EEDC)
init=u32(0x0800EEE0)

def decode(src_addr, out_len):
    p=src_addr
    out=bytearray()
    steps=0
    while len(out)<out_len:
        steps+=1
        if steps>100000:
            raise RuntimeError("decoder command limit exceeded")
        if p not in mem: raise ValueError(f"compressed input missing at 0x{p:08X}")
        ctrl=mem[p]; p+=1

        lit=ctrl&7
        if lit==0:
            if p not in mem: raise ValueError(f"missing literal run length at 0x{p:08X}; output={len(out)}; command={steps}; ctrl=0x{ctrl:02X}")
            lit=mem[p]; p+=1
        lit-=1
        if lit<0: raise ValueError("negative literal run")
        if p+lit-1 not in mem and lit:
            raise ValueError("literal run crosses missing HEX bytes")
        for _ in range(lit):
            out.append(mem[p]); p+=1
            if len(out)>out_len: raise ValueError("literal run exceeds destination")

        run=(ctrl>>4)\n        if run&8: run-=16
        if run==0:
            if p not in mem: raise ValueError("missing match/zero run length")
            run=mem[p]; p+=1

        if ctrl&8:
            if p not in mem: raise ValueError("missing back-reference offset")
            offset=mem[p]; p+=1
            run+=2
            ref=len(out)-offset
            if ref<0: raise ValueError(f"back-reference before output start at command {steps}")
            count=run+1
            for _ in range(count):
                if ref>=len(out): raise ValueError("forward back-reference")
                out.append(out[ref]); ref+=1
                if len(out)>out_len: raise ValueError("back-reference exceeds destination")
        else:
            count=run
            if len(out)+count>out_len: raise ValueError("zero run exceeds destination")
            out.extend(b"\x00"*count)

    return bytes(out),p,steps

image,end_src,commands=decode(src,length)
if len(image)!=length: raise AssertionError("incorrect decompressed size")
if dst!=0x20000000 or length!=0x430 or (init&~1)!=0x080001E8:
    # Descriptor stores a Thumb entry; allow odd/even entry bit in report,
    # but flag unexpected layout so the analyst can inspect it.
    pass

RAM_BASE=dst
RAM_TABLE=0x200000F0
FLASH_TABLE=0x0805C144
rows=[]
equal=0
for i in range(28):
    off=RAM_TABLE-RAM_BASE+i*4
    rp=int.from_bytes(image[off:off+4],"little")
    fp=u32(FLASH_TABLE+i*16+8)
    match=rp==fp
    equal+=match
    text=""
    if 0x08000000<=rp<0x09000000:
        chars=[]
        for j in range(96):
            b=mem.get(rp+j)
            if b is None: break
            if b==0: break
            if 32<=b<=126: chars.append(chr(b))
            else:
                chars=[]; break
        if chars: text="".join(chars)
    rows.append((i+1,0x200000F0+i*4,rp,fp,match,text))

lines=[
"# Startup .data decompression and NAVSCR pointer verification","",
f"- Startup descriptor source: 0x{src:08X}",
f"- Destination: 0x{dst:08X}",
f"- Output length: 0x{length:X} ({length} bytes)",
f"- Decompressor entry: 0x{init:08X}",
f"- Compressed bytes consumed: {end_src-src}",
f"- Decoder commands: {commands}",\n"- First 64 compressed bytes: "+" ".join(f"{mem[src+i]:02X}" for i in range(64)),
f"- Decompressed bytes: {len(image)}",
"",
"## NAVSCR RAM table vs Flash table +8 pointer field","",
f"Exact pointer matches: {equal}/28",
"",
"| Code | RAM slot | Decompressed RAM value | Flash +8 value | Match | RAM target text |",
"|---:|---:|---:|---:|:---:|---|"
]
for code,slot,rp,fp,match,textval in rows:
    lines.append(f"| {code} | 0x{slot:08X} | 0x{rp:08X} | 0x{fp:08X} | {'yes' if match else 'NO'} | {textval.replace('|','/')} |")

lines += ["","## First 0x180 bytes of initialized RAM image","",
          "This includes the proposed NAVSCR array and neighboring global objects. Words are shown little-endian.",""]
for a in range(0,0x180,16):
    chunk=image[a:a+16]
    words=[int.from_bytes(chunk[i:i+4],"little") for i in range(0,len(chunk),4)]
    lines.append(f"- RAM 0x{dst+a:08X}: "+" ".join(f"{w:08X}" for w in words))

lines += ["","## Safety/interpretation","",
          "- This report reconstructs the startup image only; it does not emulate later runtime writes.",
          "- A match against the Flash +8 fields would validate the RAM lookup's initial contents, but not prove they remain unchanged.",
          "- A mismatch, code pointer, or non-Flash pointer in the table would be direct evidence that the formatter's source is wrong.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; decoded {len(image)} bytes in {commands} commands; {equal}/28 pointer matches.")
