#!/usr/bin/env python3
"""Create a separate minimal HEX fix for the 2026 NAVSCR pointer-table base."""
from pathlib import Path
import struct
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS

ROOT=Path("firmware-analysis")
ORIGINAL=ROOT/"ASN_GD32F450_rev95_2026-11-09.hex"
FIXED=ROOT/"ASN_GD32F450_rev95_2026-11-09_FIXED.hex"
REPORT=ROOT/"fixed-hex-validation.md"

FLASH_TABLE=0x0805C144
PATCH_TABLE=0x0800F100
TABLE_COUNT=28
TABLE_SIZE=TABLE_COUNT*4
FORMATTER=0x08033F04
EXPECTED=bytes.fromhex("51 1E 40 F2 F0 02 89 B2 C2 F2 00 02 20 44 52 F8 21 E0")

def mov_imm(is_top, rd, imm):
    """Encode Thumb-2 MOVW/MOVT T3 immediate instruction."""
    base=0xF2C0 if is_top else 0xF240
    hw1=base | (((imm>>11)&1)<<10) | ((imm>>12)&0xF)
    hw2=(((imm>>8)&7)<<12) | (rd<<8) | (imm&0xFF)
    return struct.pack("<HH",hw1,hw2)

orig=IntelHex(str(ORIGINAL))
ih=IntelHex(str(ORIGINAL))
original_code=bytes(orig[FORMATTER+i] for i in range(len(EXPECTED)))
if original_code!=EXPECTED:
    raise RuntimeError("Formatter bytes do not match the reviewed 2026 instruction sequence")

# The chosen table area is an erased/unpopulated gap after the startup compressed
# block (which ends at 0x0800F047) and before the next populated Flash region.
present=[a for a in range(PATCH_TABLE,PATCH_TABLE+TABLE_SIZE) if a in orig]
if present:
    raise RuntimeError(f"Patch table area is not empty; first occupied byte 0x{present[0]:08X}")
if PATCH_TABLE < 0x0800F048:
    raise RuntimeError("Patch table would overlap the startup compressed source")

# Validate all 28 Flash records and build a compact 4-byte pointer table from +8.
table=bytearray()
rows=[]
for i in range(TABLE_COUNT):
    rec=FLASH_TABLE+i*16
    ptr=sum(orig[rec+8+j]<<(8*j) for j in range(4))
    if not (0x08000000<=ptr<0x08100000):
        raise RuntimeError(f"Record {i+1} has invalid string pointer 0x{ptr:08X}")
    raw=bytearray()
    for j in range(256):
        b=orig[ptr+j]
        if b==0: break
        raw.append(b)
    else:
        raise RuntimeError(f"Record {i+1} string at 0x{ptr:08X} has no NUL terminator")
    if not raw:
        raise RuntimeError(f"Record {i+1} points to an empty string")
    table.extend(struct.pack("<I",ptr))
    rows.append((i+1,ptr,len(raw),raw[:24].hex(" ")))

if len(table)!=TABLE_SIZE:
    raise AssertionError("incorrect pointer table size")

# Change only the two address-building immediates. Keep the existing code-1
# subtraction, 16-bit index, output-buffer adjustment, and scaled LDR intact.
replacement=bytearray(EXPECTED)
replacement[2:6]=mov_imm(False,2,PATCH_TABLE&0xFFFF)
replacement[8:12]=mov_imm(True,2,(PATCH_TABLE>>16)&0xFFFF)
for i,b in enumerate(replacement):
    ih[FORMATTER+i]=b
for i,b in enumerate(table):
    ih[PATCH_TABLE+i]=b

# Verify the new instructions using Capstone.
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True
decoded=list(md.disasm(bytes(ih[FORMATTER+i] for i in range(len(replacement))),FORMATTER))
expected_ops=[
    ("subs","r1, r2, #1"),
    ("movw","r2, #0xf100"),
    ("uxth","r1, r1"),
    ("movt","r2, #0x800"),
    ("add","r0, r4"),
    ("ldr.w","lr, [r2, r1, lsl #2]"),
]
actual=[(x.mnemonic.lower(),x.op_str.lower()) for x in decoded]
if len(actual)!=len(expected_ops):
    raise RuntimeError(f"Unexpected patched disassembly: {actual}")
for (am,ao),(em,eo) in zip(actual,expected_ops):
    if am!=em or ao.replace("0x00000800","0x800")!=eo:
        raise RuntimeError(f"Patched instruction mismatch: {(am,ao)} expected {(em,eo)}")

ih.write_hex_file(str(FIXED))
check=IntelHex(str(FIXED))
for i,b in enumerate(replacement):
    if check[FORMATTER+i]!=b: raise RuntimeError("formatter patch failed read-back")
for i,b in enumerate(table):
    if check[PATCH_TABLE+i]!=b: raise RuntimeError("pointer table failed read-back")
# All original bytes except the actual changed MOVW/MOVT immediate bytes must be identical.
changed={FORMATTER+i for i,(old,new) in enumerate(zip(EXPECTED,replacement)) if old!=new}
for a in orig.addresses():
    if a not in changed and check[a]!=orig[a]:
        raise RuntimeError(f"unexpected original-byte change at 0x{a:08X}")
# Exactly 112 new table bytes, and no other new addresses.
new_addresses=set(check.addresses())-set(orig.addresses())
if new_addresses!=set(range(PATCH_TABLE,PATCH_TABLE+TABLE_SIZE)):
    raise RuntimeError(f"unexpected new Flash addresses: {len(new_addresses)}")

lines=[
"# Fixed HEX validation","",
f"- Original: {ORIGINAL.name} (preserved)",
f"- Fixed output: {FIXED.name}",
"- Change: redirect the NAVSCR formatter's pointer-array base from the overlapping RAM object to a new Flash pointer table.",
f"- New table: 0x{PATCH_TABLE:08X}..0x{PATCH_TABLE+TABLE_SIZE-1:08X} ({TABLE_COUNT} pointers / {TABLE_SIZE} bytes).",
f"- Source records: 0x{FLASH_TABLE:08X}, 16-byte stride, pointer field +8.",
"- Formatter patch: only the MOVW/MOVT immediates at 0x08033F06 and 0x08033F0C changed.",
"- The existing code-1, UXTH, output-buffer adjustment, and scaled LDR instruction are unchanged.",
"- HEX read-back, Intel HEX checksums, all 28 pointers, and all original bytes outside the MOVW/MOVT pair were verified.",
"- The two MOVW/MOVT instructions occupy 8 bytes; 5 byte values actually differ.",
f"- New addresses added: exactly {len(new_addresses)}.",
"",
"## Pointer table entries","",
"| Code | Flash string pointer | String byte length | First bytes |",
"|---:|---:|---:|---|"
]
for code,ptr,n,head in rows:
    lines.append(f"| {code} | 0x{ptr:08X} | {n} | {head} |")
lines += ["","## Patched formatter disassembly",""]
for x in decoded:
    lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
lines += ["","## Scope and limitation","",
          "- This is a static HEX patch; it has not been tested on physical hardware or against a live server.",
          "- The formatter still assumes message codes are in the valid range 1..28, as did the reviewed table format. The upstream message-code validation remains a separate check.",
          "- The original 2026 HEX is not overwritten."]
REPORT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {FIXED}; {TABLE_COUNT} pointers, {len(changed)} changed code bytes, {len(new_addresses)} new Flash bytes.")
