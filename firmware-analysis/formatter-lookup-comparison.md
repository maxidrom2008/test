# NAVSCR formatter lookup comparison: 2025 vs 2026

## 2025 build — guarded Flash lookup

Formatter entry: `0x08038B4C`.

Verified Thumb instructions:
- `0x08038B4C`: load message code from `[r4,#0x1E0]`.
- `0x08038B50`: subtract 1.
- `0x08038B52`: compare with `0x1B` (27).
- `0x08038B54`: branch out if above the maximum.
- `0x08038B58/0x08038B5C`: construct Flash table base `0x080518A4`.
- `0x08038B60`: calculate record address using index * 16.
- `0x08038B64`: load first string pointer from record offset +8.
- `0x08038B90`: load second string pointer from record offset +12.

The old implementation therefore uses a bounds-checked 28-record Flash table. The two pointer fields are consumed by separate parts of the formatter.

## 2026 build — unguarded RAM lookup

Formatter entry: `0x08033EF8`.

Verified Thumb instructions:
- `0x08033F04`: `SUBS R1,R2,#1`.
- `0x08033F0A`: `UXTH R1,R1`.
- `0x08033F06/0x08033F0C`: construct RAM base `0x200000F0`.
- `0x08033F12`: `LDR.W LR,[R2,R1,LSL #2]`.
- `0x08033F22`: pass the loaded pointer as the `%s` argument to the formatting helper at `0x08020604`.

In this sequence there is no visible comparison against 27 and no out-of-range branch before the indexed load. A zero code becomes `0xFFFF` after subtraction and zero-extension. Whether upstream validation prevents such values still needs tracing.

## RAM address collision evidence

The 2026 lookup interprets `0x200000F0 + 4*(code-1)` as a pointer-to-string array. But:
- Flash vector-table word `0x08000188` contains `0x0800185B`, pointing to handler `0x0800185A`.
- That interrupt handler loads the words at `0x200000F0` and `0x200000F4` from a global object based at `0x200000AC`, then calls them as function pointers (`BLX` / `BX`).
- Another object based at `0x20000144` has code that can store a Thumb callback at `0x2000015C`, the last word of the formatter's nominal 28-slot array. The one direct call found to that dispatcher passes state 3, which does not take its 0/1/2 callback-registration branches; other indirect calls remain possible.

The first two table words therefore have a second, incompatible executable-callback use in the static image. This is a high-confidence address/layout collision candidate, but not yet proof of the runtime contents at the exact moment NAVSCR formats a message.

## Patch status and next proof

No HEX patch has been made. The safe correction depends on proving the intended source of the new string pointer and the runtime lifetime of the RAM object. The old Flash table at `0x0805C144` still has 28 records with pointer fields at +8 and +12, but simply changing the new formatter's base address is not sufficient because the new lookup uses a 4-byte stride while the Flash records use a 16-byte stride.

Next, trace the NDTP builder's message-code source and any indirect initialization/copy into `0x200000F0..0x2000015F`. Preserve the original HEX and only create a separate patched image after those facts are established.
