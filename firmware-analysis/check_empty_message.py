#!/usr/bin/env python3
"""Diagnose why NAVSCR messages arrive at the server EMPTY after the FIXED patch.

Checks performed (all static + emulation, no device needed):
1. Disassemble the original 2026 NAVSCR formatter around the patch site.
2. Disassemble the FIXED patch site, helper, and formatter continuation.
3. Find every direct BL/BLX call site of the formatter and dump the register
   setup (R0-R3, IP) before each call, to learn what R1/R2 actually contain.
4. Dump the NDTP packet builder window that calls the formatter.
5. Emulate the helper with Unicorn for a matrix of R1/R2 values and report
   which string pointer each combination produces (real NAVSCR string vs the
   20-space fallback at 0x0805F134).
"""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM

try:
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS,
                         UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                         UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R12,
                         UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
                         UC_HOOK_CODE)
    HAVE_UNICORN = True
except Exception:
    # The CI workflow only installs intelhex+capstone; install unicorn on demand.
    import subprocess, sys
    subprocess.run([sys.executable, "-m", "pip", "install", "unicorn"],
                   capture_output=True, text=True)
    try:
        from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS,
                             UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                             UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R12,
                             UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
                             UC_HOOK_CODE)
        HAVE_UNICORN = True
    except Exception as exc:  # pragma: no cover
        HAVE_UNICORN = False
        UNICORN_ERROR = str(exc)

ROOT = Path("firmware-analysis")
ORIG_HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
FIXED_HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09_FIXED.hex"
OUT = ROOT / "empty-message-report.md"

FORMATTER = 0x08033EF8
PATCH_SITE = 0x08033F04
CONTINUATION = 0x08033F16
HELPER = 0x0800F200
TABLE = 0x0800F100
BUILDER = 0x08034004
FALLBACK_STR = 0x0805F134

md = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
md.detail = True
md.skipdata = True


def load(path):
    ih = IntelHex(str(path))
    return {a: ih[a] for a in ih.addresses()}


def flash_runs(mem, min_len=8):
    addrs = sorted(a for a in mem if 0x08000000 <= a < 0x09000000)
    runs = []
    if addrs:
        start = prev = addrs[0]
        for a in addrs[1:]:
            if a != prev + 1:
                if prev - start >= min_len:
                    runs.append((start, prev + 1))
                start = a
            prev = a
        if prev - start >= min_len:
            runs.append((start, prev + 1))
    return runs


def disassemble_range(mem, lo, hi):
    out = []
    for a in range(lo, hi, 2):
        b0 = mem.get(a)
        b1 = mem.get(a + 1)
        if b0 is None or b1 is None:
            continue
        for ins in md.disasm(bytes([b0, b1]), a):
            out.append(ins)
    return out


def fmt(ins):
    return f"0x{ins.address:08X}: {ins.mnemonic} {ins.op_str}"


def read_cstr(mem, addr, limit=32):
    out = bytearray()
    for i in range(limit):
        b = mem.get(addr + i)
        if b is None or b == 0:
            break
        out.append(b)
    return bytes(out)


orig = load(ORIG_HEX)
fixed = load(FIXED_HEX)

lines = ["# Empty-message diagnosis", ""]
lines.append(f"- Original: `{ORIG_HEX.name}`")
lines.append(f"- Fixed: `{FIXED_HEX.name}`")
lines.append("- Symptom reported on device: message reaches the server but its body is empty.")
lines.append("")

# --- 1. Original formatter -------------------------------------------------
lines.append("## 1. Original 2026 formatter (0x08033EF8..0x08033F34)")
lines.append("")
for ins in disassemble_range(orig, FORMATTER, 0x08033F34):
    lines.append(f"- {fmt(ins)}")
lines.append("")

# --- 2. FIXED patch site / helper / continuation ----------------------------
lines.append("## 2. FIXED: patch site, helper, continuation")
lines.append("")
lines.append("### Patch site 0x08033F04")
for ins in disassemble_range(fixed, PATCH_SITE, PATCH_SITE + 4):
    lines.append(f"- {fmt(ins)}")
lines.append("")
lines.append(f"### Helper 0x{HELPER:08X}")
for ins in disassemble_range(fixed, HELPER, HELPER + 40):
    lines.append(f"- {fmt(ins)}")
lines.append("")
lines.append("### Continuation 0x08033F16 (expects the lookup result)")
for ins in disassemble_range(fixed, CONTINUATION, 0x08033F34):
    lines.append(f"- {fmt(ins)}")
lines.append("")
fb = read_cstr(orig, FALLBACK_STR)
lines.append(f"Fallback string 0x{FALLBACK_STR:08X}: {fb!r} (len {len(fb)})")
lines.append("")

# --- 3. Call sites of the formatter -----------------------------------------
insns = []
for start, end in flash_runs(orig):
    insns.extend(md.disasm(bytes(orig[a] for a in range(start, end)), start))
insns.sort(key=lambda x: x.address)
by_addr = {i.address: i for i in insns}

call_sites = []
for ins in insns:
    if ins.id == 0 or not ins.group(CS_GRP_CALL):
        continue
    for op in ins.operands:
        if op.type == ARM_OP_IMM and (op.imm & ~1) == FORMATTER:
            call_sites.append(ins.address)

lines.append(f"## 3. Direct call sites of the formatter 0x{FORMATTER:08X}")
lines.append("")
if not call_sites:
    lines.append("- none found")
for at in call_sites:
    lines.append(f"### Call site 0x{at:08X} — preceding context")
    idx = next((k for k, i in enumerate(insns) if i.address >= at), None)
    if idx is None:
        continue
    lo = max(0, idx - 24)
    for ins in insns[lo:idx + 1]:
        if ins.id == 0:
            continue
        mark = "  <== CALL" if ins.address == at else ""
        lines.append(f"- {fmt(ins)}{mark}")
    lines.append("")

# --- 4. Builder window -------------------------------------------------------
lines.append(f"## 4. NDTP builder window 0x{BUILDER:08X}..0x08034260")
lines.append("")
for ins in disassemble_range(orig, BUILDER, 0x08034260):
    if ins.id == 0:
        continue
    lines.append(f"- {fmt(ins)}")
lines.append("")

# --- 5. Unicorn emulation of the helper -------------------------------------
lines.append("## 5. Helper emulation (Unicorn)")
lines.append("")
if not HAVE_UNICORN:
    lines.append(f"- unicorn unavailable: {UNICORN_ERROR}")
else:
    FLASH_BASE, FLASH_SIZE = 0x08000000, 0x00080000
    RAM_BASE, RAM_SIZE = 0x20000000, 0x00020000
    RECORD = RAM_BASE + 0x100  # fake record in RAM

    def emulate(r0, r1, r2, ip=0x1234, mem_src=None, start=HELPER | 1,
                stop=CONTINUATION, max_count=2000):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.mem_map(FLASH_BASE, FLASH_SIZE)
        uc.mem_map(RAM_BASE, RAM_SIZE)
        src = mem_src if mem_src is not None else fixed
        for a, b in src.items():
            if FLASH_BASE <= a < FLASH_BASE + FLASH_SIZE:
                uc.mem_write(a, bytes([b]))
        # fake record: first halfword = 0x002A, rest zeros
        uc.mem_write(RECORD, (0x002A).to_bytes(2, "little"))
        uc.reg_write(UC_ARM_REG_R0, r0)
        uc.reg_write(UC_ARM_REG_R1, r1)
        uc.reg_write(UC_ARM_REG_R2, r2)
        uc.reg_write(UC_ARM_REG_R3, r2)
        uc.reg_write(UC_ARM_REG_R4, r0)
        uc.reg_write(UC_ARM_REG_R12, ip)
        uc.reg_write(UC_ARM_REG_SP, RAM_BASE + 0x8000)
        uc.reg_write(UC_ARM_REG_LR, stop | 1)

        def hook(uc, address, size, ud):
            if address == stop:
                uc.emu_stop()

        uc.hook_add(UC_HOOK_CODE, hook)
        try:
            uc.emu_start(start, stop, count=max_count)
        except Exception as exc:
            return {"error": str(exc)}
        regs = {
            "R0": uc.reg_read(UC_ARM_REG_R0),
            "R1": uc.reg_read(UC_ARM_REG_R1),
            "R2": uc.reg_read(UC_ARM_REG_R2),
            "R3": uc.reg_read(UC_ARM_REG_R3),
            "R4": uc.reg_read(UC_ARM_REG_R4),
            "IP": uc.reg_read(UC_ARM_REG_R12),
            "PC": uc.reg_read(UC_ARM_REG_PC),
        }
        return regs

    def describe_ptr(val):
        if not (FLASH_BASE <= val < FLASH_BASE + FLASH_SIZE):
            return None
        s = read_cstr({a: b for a, b in fixed.items()}, val, 24)
        tag = ""
        if val == FALLBACK_STR:
            tag = "  <== FALLBACK (20 spaces)"
        return f"0x{val:08X} -> {s!r}{tag}"

    lines.append("| R1 | R2 | Result PC | R0 | R1 | R2 | R3 | R4 | String at R0 |")
    lines.append("|---:|---:|---|---|---|---|---|---|---|")
    for r1 in (0, 1):
        for r2 in (0, 1, 2, 28, 29, 255):
            regs = emulate(RECORD, r1, r2)
            if "error" in regs:
                lines.append(f"| {r1} | {r2} | ERROR: {regs['error']} | | | | | | |")
                continue
            s0 = describe_ptr(regs["R0"]) or "-"
            lines.append(
                f"| {r1} | {r2} | 0x{regs['PC']:08X} | 0x{regs['R0']:08X} "
                f"| 0x{regs['R1']:08X} | 0x{regs['R2']:08X} | 0x{regs['R3']:08X} "
                f"| 0x{regs['R4']:08X} | {s0} |"
            )
    lines.append("")
    lines.append("Interpretation:")
    lines.append("- If R1=0 rows produce the fallback while R1=1 rows produce real strings,")
    lines.append("  the helper's `CMP R1, #1 / BLO` guard is wrong for the real caller context.")
    lines.append("- If R0 after the helper is not a valid string pointer, the result register")
    lines.append("  or the final ADD is wrong.")

OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}")
print(f"Formatter call sites found: {len(call_sites)}")