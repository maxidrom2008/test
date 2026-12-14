#!/usr/bin/env python3
"""Diagnose why NAVSCR messages arrive at the server EMPTY after the FIXED patch.

v3 changes (per HANDOFF "next steps" #1):
  * 4b now dumps 256 bytes of the record buffer (not 48) so the whole NAVSCR
    XML and the <MSG> body become visible.
  * 4b captures the sprintf return value (R0 right after the bl at 0x08033F26,
    i.e. at 0x08033F2A) and the final record offset halfword, to test the
    "length vs pointer" hypothesis.
  * 4b extracts the <MSG ...>...</MSG> body per code and prints full dumps for
    representative codes.
  * New section 5 disassembles the ORIGINAL 2025 formatter (0x08038B4C) and
    records its interface. The 2025 build reads the message code from
    [r4,#0x1E0] and consumes TWO string pointers (+8 and +12) from a
    bounds-checked Flash table at 0x080518A4, so it is NOT a drop-in "same
    scenario" as the 2026 formatter (code in R2, single pointer). The dump is
    the evidence needed to map the 2025 interface before an apples-to-apples
    emulation comparison.
"""
from pathlib import Path
from intelhex import IntelHex
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS, CS_GRP_CALL
from capstone.arm import ARM_OP_IMM

ROOT = Path("firmware-analysis")
ORIG_HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09.hex"
FIXED_HEX = ROOT / "ASN_GD32F450_rev95_2026-11-09_FIXED.hex"
Y2025_HEX = ROOT / "ASN_GD32F450_rev95_2025-07-14.hex"
OUT = ROOT / "empty-message-report.md"

FORMATTER = 0x08033EF8
PATCH_SITE = 0x08033F04
SPRINTF_CALL = 0x08033F26      # bl #0x08020604
AFTER_SPRINTF = 0x08033F2A     # first instruction after sprintf returns
CONTINUATION = 0x08033F16
HELPER = 0x0800F200
TABLE = 0x0800F100
RET_STOP = 0x0800F180  # free flash area used as emulation return target
BUILDER = 0x08034004
FALLBACK_STR = 0x0805F134
FORMATTER_2025 = 0x08038B4C
DUMP_LEN = 256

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


def extract_msg(raw):
    """Return (msg_body, msg_tag) from a NAVSCR XML buffer, or (None, None)."""
    txt = raw.decode("cp1251", errors="replace")
    i = txt.find("<MSG id=")
    if i < 0:
        return None, None
    j = txt.find(">", i)
    k = txt.find("</MSG>", j + 1)
    if j < 0:
        return None, txt[i:i + 48]
    if k < 0:
        return txt[j + 1:j + 49], txt[i:]
    return txt[j + 1:k], txt[i:k + 6]


def interp_return(val):
    if val is None:
        return "n/a"
    if val == 0:
        return "0 (suspicious: zero length/pointer)"
    if val < 0x10000:
        return f"{val} (looks like a LENGTH)"
    if 0x08000000 <= val < 0x09000000:
        return f"0x{val:08X} (FLASH pointer, NOT a length)"
    if 0x20000000 <= val < 0x21000000:
        return f"0x{val:08X} (RAM pointer, NOT a length)"
    return f"0x{val:08X} (unexpected)"


orig = load(ORIG_HEX)
fixed = load(FIXED_HEX)
y2025 = load(Y2025_HEX)
orig_insns = sweep(orig)
fixed_insns = sweep(fixed)

lines = ["# Empty-message diagnosis (v3)", ""]
lines.append(f"- Original: `{ORIG_HEX.name}`")
lines.append(f"- Fixed: `{FIXED_HEX.name}`")
lines.append(f"- 2025 reference: `{Y2025_HEX.name}`")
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

    # 4b. full formatter emulation, extended dump + sprintf return + offset
    lines.append("### 4b. Full formatter emulation (FIXED) — 256-byte dump, sprintf return, offset")
    lines.append("")
    lines.append(f"Record at 0x{RECORD:08X}; offset halfword at 0x{RECORD:08X}, XML written at 0x{RECORD+2:08X}.")
    lines.append(f"sprintf return captured at 0x{AFTER_SPRINTF:08X} (R0 right after `bl #0x08020604`).")
    lines.append("")
    lines.append("| code | sprintf R0 | R0 meaning | final offset [record] | <MSG> body |")
    lines.append("|---:|---:|---|---:|---|")
    full_dumps = {}
    for r2 in list(range(1, 29)) + [0, 29, 255]:
        uc = new_uc(fixed)
        uc.reg_write(UC_ARM_REG_R0, RECORD)
        uc.reg_write(UC_ARM_REG_R1, 0)
        uc.reg_write(UC_ARM_REG_R2, r2)
        uc.reg_write(UC_ARM_REG_R12, 0x1234)
        uc.reg_write(UC_ARM_REG_SP, SP_TOP)
        uc.reg_write(UC_ARM_REG_LR, RET_STOP | 1)

        cap = {"sprintf_r0": None}

        def hook2(uc, address, size, ud, _cap=cap):
            if address == AFTER_SPRINTF:
                _cap["sprintf_r0"] = uc.reg_read(UC_ARM_REG_R0)
            elif address == RET_STOP:
                uc.emu_stop()

        uc.hook_add(UC_HOOK_CODE, hook2)
        try:
            uc.emu_start(FORMATTER | 1, RET_STOP, count=500000)
        except Exception as exc:
            lines.append(f"| {r2} | ERROR: {exc} | | | |")
            continue
        raw = bytes(uc.mem_read(RECORD + 2, DUMP_LEN))
        final_off = int.from_bytes(bytes(uc.mem_read(RECORD, 2)), "little")
        sr0 = cap["sprintf_r0"]
        msg, _tag = extract_msg(raw)
        if r2 in (1, 14, 28, 0, 29):
            full_dumps[r2] = raw
        msg_disp = (msg[:44] + "...") if msg and len(msg) > 44 else (msg if msg is not None else "-")
        lines.append(f"| {r2} | {sr0 if sr0 is not None else 'n/a'} | {interp_return(sr0)} | {final_off} | {msg_disp} |")
    lines.append("")

    lines.append("#### Representative full buffers (cp1251, first 256 bytes from record+2)")
    lines.append("")
    for r2, raw in full_dumps.items():
        txt = c1251(raw).split("\x00")[0]
        lines.append(f"- code {r2}: {txt!r}")
    lines.append("")

    lines.append("Interpretation:")
    lines.append("- `sprintf R0` is the value the formatter adds to the record offset. If it is a")
    lines.append("  small number it is a LENGTH (offset stays valid); if it is a Flash/RAM pointer")
    lines.append("  the offset is corrupted and downstream CIPSEND would send a wrong/zero length.")
    lines.append("- `final offset [record]` should equal sprintf R0 when the initial offset is 0.")
    lines.append("- The `<MSG>` body shows whether `%s` receives the NAVSCR string (hypothesis 4).")
    lines.append("")

# --- 5. 2025 formatter interface ----------------------------------------------
lines.append("## 5. Original 2025 formatter (0x08038B4C) — interface map")
lines.append("")
lines.append("The 2025 build is the working reference. Its formatter is NOT a drop-in")
lines.append("equivalent of the 2026 one, so a literal \"same scenario\" emulation needs")
lines.append("adaptation. Evidence below (aligned sweep over the 2025 image).")
lines.append("")
y2025_insns = sweep(y2025)
lo = FORMATTER_2025 - 0x30
hi = FORMATTER_2025 + 0x90
lines.append(f"### Disassembly 0x{lo:08X}..0x{hi:08X}")
lines.append("")
found = 0
for ins in window(y2025_insns, lo, hi):
    if ins.id == 0:
        continue
    mark = "  <== entry" if ins.address == FORMATTER_2025 else ""
    lines.append(f"- {fmt(ins)}{mark}")
    found += 1
if not found:
    lines.append("- no decoded instructions in this range")
lines.append("")
lines.append("Known 2025 interface (from formatter-lookup-comparison.md, to be confirmed")
lines.append("against the dump above):")
lines.append("- message code is read from `[r4,#0x1E0]` (NOT passed in R2 like 2026);")
lines.append("- bounds check against 27 (codes 1..28);")
lines.append("- Flash table base 0x080518A4, 28 entries x 16 bytes;")
lines.append("- TWO string pointers consumed per entry: record+8 and record+12.")
lines.append("")
lines.append("Next step: map the 2025 prologue/epilogue and output-buffer layout from the")
lines.append("dump above, then run an adapted 2025 emulation and compare buffer+offset")
lines.append("semantics with 4b (2026 FIXED).")

OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"Wrote {OUT}; call sites: {len(call_sites)}")