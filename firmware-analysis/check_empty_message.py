#!/usr/bin/env python3
"""Diagnose why NAVSCR messages arrive at the server EMPTY after the FIXED patch.

v2: aligned disassembly via contiguous-range sweep (repo convention),
unicorn 2.x register imports, helper-only emulation matrix, and a full
formatter emulation that runs the patched formatter end-to-end (including
the firmware's own sprintf) for every message code and dumps the buffer.
"""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM

ROOT = Path("firmware-analysis")
ORIG_HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
FIXED_HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09_FIXED.hex"
OUT = ROOT / "empty-message-report.md"

FORMATTER = 0x08033EF8
PATCH_SITE = 0x08033F04
CONTINUATION = 0x08033F16
HELPER = 0x0800F200
TABLE = 0x0800F100
RET_STOP = 0x0800F180  # free flash area used as emulation return target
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


def sweep(mem):
    """Aligned linear sweep over contiguous flash ranges (repo convention)."""
    insns = []
    for start, end in flash_runs(mem):
        insns.extend(md.disasm(bytes(mem[a] for a in range(start, end)), start))
    insns.sort(key=lambda x: x.address)
    return insns


def window(insns, lo, hi):
    return [i for i in insns if lo <= i.address < hi]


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


def c1251(raw):
    try:
        return raw.decode("cp1251")
    except Exception:
        return repr(raw)


orig = load(ORIG_HEX)
fixed = load(FIXED_HEX)
orig_insns = sweep(orig)
fixed_insns = sweep(fixed)

lines = ["# Empty-message diagnosis (v2)", ""]
lines.append(f"- Original: `{ORIG_HEX.name}`")
lines.append(f"- Fixed: `{FIXED_HEX.name}`")
lines.append("- Symptom on device: message reaches the server but its body is empty.")
lines.append("")

# --- 1. Original formatter ---------------------------------------------------
lines.append("## 1. Original 2026 formatter (aligned)")
lines.append("")
for ins in window(orig_insns, FORMATTER, 0x08033F34):
    lines.append(f"- {fmt(ins)}")
lines.append("")

# --- 2. FIXED helper with decoded immediates ----------------------------------
lines.append("## 2. FIXED helper (aligned) — key encodings")
lines.append("")
helper_insns = window(fixed_insns, HELPER, HELPER + 40)
for ins in helper_insns:
    lines.append(f"- {fmt(ins)}")
lines.append("")
lines.append("Decoded 32-bit encodings of interest:")
for ins in helper_insns:
    if ins.mnemonic.lower() in ("movw", "movt", "ldr", "ldr.w", "add", "b", "b.w", "subs", "lsls", "cmp", "blo", "bhi"):
        lines.append(f"- 0x{ins.address:08X}: {ins.mnemonic} {ins.op_str}")
lines.append("")
fb = read_cstr(orig, FALLBACK_STR)
lines.append(f"Fallback string 0x{FALLBACK_STR:08X}: {fb!r} (len {len(fb)})")
lines.append("")

# --- 3. Call sites -------------------------------------------------------------
call_sites = []
for ins in orig_insns:
    if ins.id == 0 or not ins.group(CS_GRP_CALL):
        continue
    for op in ins.operands:
        if op.type == ARM_OP_IMM and (op.imm & ~1) == FORMATTER:
            call_sites.append(ins.address)

lines.append(f"## 3. Direct call sites of formatter 0x{FORMATTER:08X}: {len(call_sites)}")
lines.append("")
for at in call_sites:
    idx = next((k for k, i in enumerate(orig_insns) if i.address >= at), None)
    if idx is None:
        continue
    lines.append(f"### Call site 0x{at:08X}")
    for ins in orig_insns[max(0, idx - 24):idx + 1]:
        if ins.id == 0:
            continue
        mark = "  <== CALL" if ins.address == at else ""
        lines.append(f"- {fmt(ins)}{mark}")
    lines.append("")

# --- 4. Emulation --------------------------------------------------------------
lines.append("## 4. Emulation (Unicorn)")
lines.append("")
UC_IMPORT_ERROR = None
try:
    try:
        import unicorn  # noqa: F401
    except ImportError:
        import subprocess, sys
        subprocess.run([sys.executable, "-m", "pip", "install", "unicorn"],
                       capture_output=True, text=True)
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS,
                         UC_HOOK_CODE)
    try:
        from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                       UC_ARM_REG_R2, UC_ARM_REG_R3,
                                       UC_ARM_REG_R4, UC_ARM_REG_R12,
                                       UC_ARM_REG_SP, UC_ARM_REG_LR,
                                       UC_ARM_REG_PC)
    except ImportError:
        from unicorn import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                             UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R12,
                             UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)
except Exception as exc:
    UC_IMPORT_ERROR = str(exc)

if UC_IMPORT_ERROR:
    lines.append(f"- unicorn unavailable: {UC_IMPORT_ERROR}")
else:
    FLASH_BASE, FLASH_SIZE = 0x08000000, 0x00080000
    RAM_BASE, RAM_SIZE = 0x20000000, 0x00020000
    RECORD = RAM_BASE + 0x100
    SP_TOP = RAM_BASE + 0x18000

    def new_uc(mem_src):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        uc.mem_map(FLASH_BASE, FLASH_SIZE)
        uc.mem_map(RAM_BASE, RAM_SIZE)
        for a, b in mem_src.items():
            if FLASH_BASE <= a < FLASH_BASE + FLASH_SIZE:
                uc.mem_write(a, bytes([b]))
        # synthetic record: first halfword = 0 (fill offset), rest zeros
        uc.mem_write(RECORD, (0).to_bytes(2, "little"))
        return uc

    def regs_of(uc):
        return {
            "R0": uc.reg_read(UC_ARM_REG_R0),
            "R1": uc.reg_read(UC_ARM_REG_R1),
            "R2": uc.reg_read(UC_ARM_REG_R2),
            "R3": uc.reg_read(UC_ARM_REG_R3),
            "R4": uc.reg_read(UC_ARM_REG_R4),
            "IP": uc.reg_read(UC_ARM_REG_R12),
            "LR": uc.reg_read(UC_ARM_REG_LR),
            "PC": uc.reg_read(UC_ARM_REG_PC),
        }

    def str_at(regs, val):
        if not (FLASH_BASE <= val < FLASH_BASE + FLASH_SIZE):
            return None
        return c1251(read_cstr(fixed, val, 24))

    # 4a. helper-only matrix
    lines.append("### 4a. Helper-only emulation (stop at continuation 0x08033F16)")
    lines.append("")
    lines.append("| R2 (code) | stop PC | R0 | LR | string at LR | string at R0 |")
    lines.append("|---:|---|---|---|---|---|")
    for r2 in (0, 1, 2, 28, 29, 255):
        uc = new_uc(fixed)
        uc.reg_write(UC_ARM_REG_R0, RECORD)
        uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_R2, r2)
        uc.reg_write(UC_ARM_REG_R3, r2)
        uc.reg_write(UC_ARM_REG_R4, RECORD)
        uc.reg_write(UC_ARM_REG_R12, 0x1234)
        uc.reg_write(UC_ARM_REG_SP, SP_TOP)
        uc.reg_write(UC_ARM_REG_LR, CONTINUATION | 1)

        def hook(uc, address, size, ud):
            if address == CONTINUATION:
                uc.emu_stop()

        uc.hook_add(UC_HOOK_CODE, hook)
        try:
            uc.emu_start(HELPER | 1, CONTINUATION, count=2000)
        except Exception as exc:
            lines.append(f"| {r2} | ERROR: {exc} | | | | |")
            continue
        r = regs_of(uc)
        slr = str_at(r, r["LR"]) or "-"
        s0 = str_at(r, r["R0"]) or "-"
        lines.append(f"| {r2} | 0x{r['PC']:08X} | 0x{r['R0']:08X} | 0x{r['LR']:08X} | {slr} | {s0} |")
    lines.append("")

    # 4b. full formatter emulation
    lines.append("### 4b. Full formatter emulation (patched formatter + firmware sprintf)")
    lines.append("")
    lines.append(f"Record at 0x{RECORD:08X} (first halfword = 0), buffer result read at 0x{RECORD+2:08X}.")
    lines.append("")
    lines.append("| R2 (code) | result PC | buffer content (cp1251) |")
    lines.append("|---:|---|---|")
    for r2 in list(range(1, 29)) + [0, 29, 255]:
        uc = new_uc(fixed)
        uc.reg_write(UC_ARM_REG_R0, RECORD)
        uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_R2, r2)
        uc.reg_write(UC_ARM_REG_R12, 0x1234)
        uc.reg_write(UC_ARM_REG_SP, SP_TOP)
        uc.reg_write(UC_ARM_REG_LR, RET_STOP | 1)

        def hook2(uc, address, size, ud):
            if address == RET_STOP:
                uc.emu_stop()

        uc.hook_add(UC_HOOK_CODE, hook2)
        try:
            uc.emu_start(FORMATTER | 1, RET_STOP, count=500000)
        except Exception as exc:
            lines.append(f"| {r2} | ERROR: {exc} | |")
            continue
        r = regs_of(uc)
        raw = bytes(uc.mem_read(RECORD + 2, 48))
        txt = c1251(raw.split(b"\x00")[0]).rstrip()
        lines.append(f"| {r2} | 0x{r['PC']:08X} | {txt!r} |")
    lines.append("")
    lines.append("Interpretation:")
    lines.append("- 4a shows which codes take the fallback and where the string pointer lands.")
    lines.append("- 4b is the end-to-end check: every code 1..28 must produce its NAVSCR")
    lines.append("  string in the buffer; codes outside 1..28 must produce the 20-space fallback.")
    lines.append("- If 4b shows empty/garbage buffers for valid codes, the patch itself is broken")
    lines.append("  (table base, result register, or sprintf handoff).")

OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}; call sites: {len(call_sites)}")