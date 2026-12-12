#!/usr/bin/env python3
"""Execute the firmware's actual startup decompressor in an ARM Thumb emulator."""
from pathlib import Path
from intelhex import IntelHex
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP, UC_ARM_REG_LR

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

FLASH_BASE=0x08000000
FLASH_SIZE=0x00100000
RAM_BASE=0x20000000
RAM_SIZE=0x00010000
RETURN=0x080FF000

uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB|UC_MODE_MCLASS)
uc.mem_map(FLASH_BASE,FLASH_SIZE)
uc.mem_map(RAM_BASE,RAM_SIZE)
# Unspecified Intel HEX bytes are erased Flash (0xFF).
flash=bytearray([0xFF])*FLASH_SIZE
for a in ih.addresses():
    if FLASH_BASE<=a<FLASH_BASE+FLASH_SIZE:
        flash[a-FLASH_BASE]=ih[a]
uc.mem_write(FLASH_BASE,bytes(flash))
uc.mem_write(RAM_BASE,bytes(RAM_SIZE))

stopped={"yes":False}
def hook(emu,address,size,user):
    if address==RETURN:
        stopped["yes"]=True
        emu.emu_stop()
uc.hook_add(UC_HOOK_CODE,hook)

uc.reg_write(UC_ARM_REG_R0,src)
uc.reg_write(UC_ARM_REG_R1,dst)
uc.reg_write(UC_ARM_REG_R2,length)
uc.reg_write(UC_ARM_REG_SP,RAM_BASE+RAM_SIZE-0x100)
uc.reg_write(UC_ARM_REG_LR,RETURN|1)
try:
    uc.emu_start((entry|1),RETURN+2,timeout=5_000_000,count=2_000_000)
except Exception as e:
    raise RuntimeError(f"Thumb decompressor emulation failed: {e}") from e
if not stopped["yes"]:
    raise RuntimeError("Decompressor did not return before instruction limit/timeout")

image=bytes(uc.mem_read(dst,length))
FLASH_TABLE=0x0805C144
rows=[]
equal=0
for i in range(28):
    off=0xF0+i*4
    rp=int.from_bytes(image[off:off+4],"little")
    fp=u32(FLASH_TABLE+i*16+8)
    match=rp==fp
    equal+=match
    txt=""
    if FLASH_BASE<=rp<FLASH_BASE+FLASH_SIZE:
        raw=bytes(uc.mem_read(rp,96))
        end=raw.find(b"\\0")
        candidate=raw[:end if end>=0 else len(raw)]
        if candidate and all(32<=b<=126 for b in candidate):
            txt=candidate.decode("ascii","replace")
    rows.append((i+1,RAM_BASE+off,rp,fp,match,txt))

lines=[
"# Startup .data image: emulated firmware decompressor","",
f"- Descriptor source: 0x{src:08X}",
f"- Destination: 0x{dst:08X}",
f"- Output length: 0x{length:X} ({length} bytes)",
f"- Decompressor entry: 0x{entry:08X}",
"- Execution: actual Thumb instructions emulated; no hand-reimplemented codec.",
f"- Return observed: {stopped['yes']}",
"",
"## NAVSCR RAM table vs Flash table +8 pointer field","",
f"Exact pointer matches: {equal}/28",
"",
"| Code | RAM slot | Decompressed RAM value | Flash +8 value | Match | RAM target text |",
"|---:|---:|---:|---:|:---:|---|"
]
for code,slot,rp,fp,match,txt in rows:
    lines.append(f"| {code} | 0x{slot:08X} | 0x{rp:08X} | 0x{fp:08X} | {'yes' if match else 'NO'} | {txt.replace('|','/')} |")
lines += ["","## First 0x180 bytes of initialized RAM image","",
          "Words are little-endian; this includes the proposed pointer table and neighboring globals.",""]
for off in range(0,0x180,16):
    chunk=image[off:off+16]
    words=[int.from_bytes(chunk[i:i+4],"little") for i in range(0,16,4)]
    lines.append(f"- RAM 0x{RAM_BASE+off:08X}: "+" ".join(f"{w:08X}" for w in words))
lines += ["","## Interpretation","",
          "- This is the initial .data state produced by the actual Thumb routine, not a static approximation.",
          "- The comparison tests the RAM table against the 28 Flash records' +8 pointer fields.",
          "- Later runtime writes are not emulated here; the separate cross-reference report identifies known callback accesses.",
          "- No firmware bytes are modified."]
OUT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {OUT}; {equal}/28 initial RAM pointers match the Flash table.")
