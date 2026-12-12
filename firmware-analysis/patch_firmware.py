#!/usr/bin/env python3
"""Create a separate guarded HEX fix for the 2026 NAVSCR pointer-table base."""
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
HELPER=0x0800F200
FORMATTER=0x08033F04
CONTINUATION=0x08033F16
SITE=bytes.fromhex("DB F7 7C B9 00 BF 00 BF 00 BF 00 BF 00 BF 00 BF 00 BF")
HELPER_CODE=bytes.fromhex(
    "01 2A 0A D3 1C 2A 08 D8 51 1E 89 00 "
    "4F F2 00 12 C0 F6 00 02 52 F8 01 E0 03 E0 "
    "4F F2 34 1E C0 F6 05 0E 20 44 24 F0 77 BE"
)
TABLE_COUNT=28
TABLE_SIZE=TABLE_COUNT*4
EMPTY_STRING=0x0805F134

print("Loading original HEX...", flush=True)
orig=IntelHex(str(ORIGINAL))
ih=IntelHex(str(ORIGINAL))
orig_data=orig.todict()
old_site=bytes(orig[FORMATTER+i] for i in range(18))
if len(old_site)!=18:
    raise RuntimeError("Cannot read formatter patch site")

# Both payload regions must be empty in the original image.
for base,size,label in ((PATCH_TABLE,TABLE_SIZE,"pointer table"),(HELPER,len(HELPER_CODE),"helper")):
    occupied=[a for a in range(base,base+size) if a in orig_data]
    if occupied:
        raise RuntimeError(f"{label} area occupied at 0x{occupied[0]:08X}")
if PATCH_TABLE<0x0800F048 or HELPER<PATCH_TABLE+TABLE_SIZE:
    raise RuntimeError("Patch payload overlaps startup data or itself")

# Validate all 28 Flash records and build a compact 4-byte pointer table from +8.
print("Validating source strings and building pointer table...", flush=True)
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

# Invalid message codes fall back to a safe blank/space string.
fallback=bytearray()
for j in range(256):
    b=orig[EMPTY_STRING+j]
    if b==0: break
    fallback.append(b)
else:
    raise RuntimeError("Fallback string is not NUL-terminated")
if not fallback:
    raise RuntimeError("Fallback string is empty")

for base,data in ((FORMATTER,SITE),(HELPER,HELPER_CODE),(PATCH_TABLE,table)):
    for i,b in enumerate(data):
        ih[base+i]=b

# Verify branch targets and helper control flow with Capstone.
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB|CS_MODE_MCLASS); md.detail=True
site_ins=list(md.disasm(bytes(ih[FORMATTER+i] for i in range(len(SITE))),FORMATTER))
helper_ins=list(md.disasm(bytes(ih[HELPER+i] for i in range(len(HELPER_CODE))),HELPER))
if len(site_ins)!=8 or site_ins[0].mnemonic.lower()!="b.w" or "0x800f200" not in site_ins[0].op_str.lower():
    raise RuntimeError("Patch-site branch does not target the helper")
if len(helper_ins)!=14:
    raise RuntimeError(f"Unexpected helper instruction count: {len(helper_ins)}")
mn=[x.mnemonic.lower() for x in helper_ins]
if mn[:4]!=["cmp","blo","cmp","bhi"]:
    raise RuntimeError(f"Range guard disassembly mismatch: {mn[:4]}")
if helper_ins[8].mnemonic.lower() not in ("ldr.w","ldr"):
    raise RuntimeError("Pointer load instruction missing")
if "0x80033f16" not in helper_ins[-1].op_str.lower():
    raise RuntimeError("Helper does not branch back to formatter continuation")
if "0xf134" not in helper_ins[10].op_str.lower() or "0x805" not in helper_ins[11].op_str.lower():
    raise RuntimeError("Invalid-code fallback pointer is not encoded correctly")

print("Writing fixed HEX...", flush=True)
ih.write_hex_file(str(FIXED))
print("Reading fixed HEX back...", flush=True)
check=IntelHex(str(FIXED))
check_data=check.todict()
for base,data in ((FORMATTER,SITE),(HELPER,HELPER_CODE),(PATCH_TABLE,table)):
    for i,b in enumerate(data):
        if check_data.get(base+i)!=b: raise RuntimeError(f"read-back mismatch at 0x{base+i:08X}")
allowed=set(range(FORMATTER,FORMATTER+len(SITE)))
changed={a for a in allowed if orig_data[a]!=check_data[a]}
print("Comparing original and fixed HEX address maps...", flush=True)
for a,b in orig_data.items():
    if a not in changed and check_data.get(a)!=b:
        raise RuntimeError(f"unexpected original-byte change at 0x{a:08X}")
new_addresses=set(check_data)-set(orig_data)
expected_new=set(range(PATCH_TABLE,PATCH_TABLE+TABLE_SIZE))|set(range(HELPER,HELPER+len(HELPER_CODE)))
if new_addresses!=expected_new:
    raise RuntimeError(f"unexpected new Flash addresses: {len(new_addresses)}")

lines=[
"# Fixed HEX validation","",
f"- Original: {ORIGINAL.name} (preserved)",
f"- Fixed output: {FIXED.name}",
"- Root cause: NAVSCR formatter indexed unrelated initialized RAM fields at 0x200000F0.",
f"- Pointer table: 0x{PATCH_TABLE:08X}..0x{PATCH_TABLE+TABLE_SIZE-1:08X} ({TABLE_COUNT} pointers).",
f"- Guarded helper: 0x{HELPER:08X}..0x{HELPER+len(HELPER_CODE)-1:08X}.",
"- Valid codes 1..28 load the corresponding existing Flash string pointer from record +8.",
"- Code 0 and codes above 28 use the NUL-terminated fallback string at 0x0805F134.",
"- The patch-site branch replaces the original 18-byte lookup sequence and returns to 0x08033F16.",
f"- Actual changed bytes in the original formatter site: {len(changed)} of 18.",
f"- New Flash bytes: {len(new_addresses)} (112-byte pointer table + 40-byte helper).",
"- All 28 source pointers and the fallback string are NUL-terminated.",
"- Intel HEX was written and read back; all record checksums and all original bytes outside the patch site were verified.",
"- Static validation only: no physical-device or live-server test has been performed.",
"- Original 2026 HEX is not overwritten.",
"",
"## Pointer table entries","",
"| Code | Flash string pointer | String byte length | First bytes |",
"|---:|---:|---:|---|"
]
for code,ptr,n,head in rows:
    lines.append(f"| {code} | 0x{ptr:08X} | {n} | {head} |")
lines += ["","## Helper disassembly",""]
for x in helper_ins:
    lines.append(f"- 0x{x.address:08X}: {x.mnemonic} {x.op_str}")
REPORT.write_text("\n".join(lines)+"\n",encoding="utf-8")
print(f"Wrote {FIXED}; {len(changed)} changed site bytes, {len(new_addresses)} new Flash bytes, range guard enabled.")
