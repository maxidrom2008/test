# Message table migration: 2025 vs 2026

## 2025 build

The NAVSCR formatter at `0x08038B4C` indexes a Flash table beginning at `0x080518A4`. It uses 28 entries, each 16 bytes, and reads pointer fields at offsets `+8` and `+12`. The table entries point to text strings in the Flash image. This is the formatter's direct source for the message text.

## 2026 build

The 28-entry, 16-byte text table still exists in Flash at `0x0805C144`. Its two pointer fields again point to the corresponding display strings. The text entries match the 2025 table semantically (for example, entry labels 01 through 28 and their associated descriptions), although the Flash addresses have moved.

However, the 2026 NAVSCR QUERY formatter at `0x08033EF8` does **not** index that Flash table. Its instructions construct RAM address `0x200000F0`:
- `0x08033F06`: `MOVW R2, #0x00F0`
- `0x08033F0C`: `MOVT R2, #0x2000`
- `0x08033F10`: indexed load `LDR.W LR, [R2, R1, LSL #2]`, where `R1 = message_code - 1` (instruction bytes verified in the HEX image).

So the formatter reads a 28-entry pointer array in RAM, not the existing 28-entry Flash text table.

## What this proves — and what it does not

Proven:
1. The Flash text table was relocated and its content remains present in 2026.
2. The 2026 formatter switched its lookup source to a RAM pointer array at `0x200000F0`.
3. This is a material implementation change on the exact message-formatting path implicated by the reported failure.

Not yet proven:
1. Whether the RAM array is populated at boot, populated lazily, or filled by another subsystem.
2. Whether its 28 pointers match the corresponding Flash table pointers.
3. Whether a zero/invalid pointer is actually observed when the formatter runs.

The raw byte sequence `F0 00 00 20` also appears inside a non-code text/data region; that occurrence is not evidence of a pointer. The RAM address above is established from the MOVW/MOVT instruction pair in executable code.

## Next decisive test

Trace the initialization/copy path for `0x200000F0..0x2000015F` and compare the resulting 28 pointers against the Flash table's `+8` fields. If the array is not initialized or contains mismatched pointers, the smallest safe correction is likely to restore a valid pointer table or change the formatter to use the verified Flash table. Do not patch until the write/initialization path is established.
