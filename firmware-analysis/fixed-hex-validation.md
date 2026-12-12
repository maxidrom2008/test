# Fixed HEX validation

- Original image preserved: ASN_GD32F450_rev95_2026-11-09.hex
- Fixed image: ASN_GD32F450_rev95_2026-11-09_FIXED.hex
- Root cause: formatter indexed 28 words at 0x200000F0, which startup initializes as unrelated RAM fields/callbacks.
- Startup data reconstruction: 112 commands, 1072 bytes, source 0x800EEF8 through 0x800F046.
- Initial RAM pointer-table values matching the 28 Flash string pointers: 0/28.
- Fix: redirect the formatter's table base to a new 28-entry Flash pointer array at 0x0800F100.
- Pointer source: 0x0805C144 + 16*code_index + 8; all 28 target strings have a NUL terminator.
- The MOVW/MOVT instruction pair occupies 8 bytes; 5 byte values actually differ at 0x08033F06 and 0x08033F0C.
- Added exactly 112 bytes for the pointer array; no other addresses were added.
- Generated Intel HEX checksums verified on every record; full byte-for-byte readback verified.
- This patch is statically validated only; no physical device/server test has been performed.

## First 8 startup RAM values vs correct Flash strings

| Code | Startup RAM value | Correct Flash string pointer |
|---:|---:|---:|
| 1 | 0x80011E3 | 0x805F7EE |
| 2 | 0x800112F | 0x805F674 |
| 3 | 0x0 | 0x805F5A2 |
| 4 | 0x0 | 0x805F47C |
| 5 | 0x0 | 0x805FD6C |
| 6 | 0x0 | 0x805FBFB |
| 7 | 0x0 | 0x805FB1E |
| 8 | 0x20002CA8 | 0x805FF13 |

## 28-entry pointer array

| Code | Flash pointer | String byte length | First bytes |
|---:|---:|---:|---|
| 1 | 0x805F7EE | 20 | 30 31 2d c2 fb e7 ee e2 20 ef ee e6 e0 f0 ed ee e9 20 20 20 |
| 2 | 0x805F674 | 20 | 30 32 2d c2 fb e7 ee e2 20 ef ee eb e8 f6 e8 e8 20 20 20 20 |
| 3 | 0x805F5A2 | 20 | 30 33 2d c2 fb e7 ee e2 20 f1 ea ee f0 ee e9 20 20 20 20 20 |
| 4 | 0x805F47C | 20 | 30 34 2d c2 fb e7 ee e2 20 c3 c8 c1 c4 c4 20 20 20 20 20 20 |
| 5 | 0x805FD6C | 20 | 30 35 2d c2 fb e7 ee e2 20 f2 e5 f5 ed e8 f7 e5 f1 ea ee e9 |
| 6 | 0x805FBFB | 20 | 30 36 2d c2 fb e7 ee e2 20 d1 eb f3 e6 e1 fb 20 e1 e5 e7 2d |
| 7 | 0x805FB1E | 20 | 30 37 2d c2 fb e7 ee e2 20 e4 e8 f1 ef e5 f2 f7 e5 f0 e0 20 |
| 8 | 0x805FF13 | 20 | 30 38 2d d1 f5 ee e4 3a 20 d2 e5 f5 ed e8 f7 e5 f1 ea e0 ff |
| 9 | 0x805F881 | 20 | 30 39 2d d1 f5 ee e4 3a 20 cd e5 e8 f1 ef f0 e0 e2 2d 20 20 |
| 10 | 0x805FA90 | 20 | 31 30 2d d1 f5 ee e4 3a 20 dd ea f1 ef eb f3 e0 f2 e0 2d 20 |
| 11 | 0x805F620 | 20 | 31 31 2d d1 f5 ee e4 3a 20 c1 f0 e8 e3 e0 e4 e0 20 20 20 20 |
| 12 | 0x805F491 | 20 | 31 32 2d d1 f5 ee e4 3a 20 c4 20 d2 20 cf 20 20 20 20 20 20 |
| 13 | 0x805F32C | 20 | 31 33 2d cf ee 20 f2 f0 e0 f1 f1 e5 20 20 20 20 20 20 20 20 |
| 14 | 0x805FB87 | 20 | 31 34 2d c3 ee f2 ee e2 20 ea 20 e4 e2 e8 e6 e5 ed e8 fe 20 |
| 15 | 0x805F818 | 20 | 31 35 2d c2 ee e7 e2 f0 e0 f2 20 e2 20 ef e0 f0 ea 20 20 20 |
| 16 | 0x805F857 | 20 | 31 36 2d c2 ee e7 e2 f0 e0 f2 20 e2 20 ef e0 f0 ea 2c 20 20 |
| 17 | 0x805FBE6 | 20 | 31 37 2d d0 e0 e1 ee f2 e0 20 e7 e0 ea ee ed f7 e5 ed e0 2c |
| 18 | 0x805F3BF | 20 | 31 38 2d cd f3 e6 e5 ed 20 ee e1 e5 e4 20 20 20 20 20 20 20 |
| 19 | 0x805F356 | 20 | 31 39 2d cd e5 f2 20 f1 ec e5 ed fb 20 20 20 20 20 20 20 20 |
| 20 | 0x805FAA5 | 20 | 32 30 2d d1 ea ee ef eb e5 ed e8 e5 20 ef ee f1 f2 ee 2d 20 |
| 21 | 0x805FB5D | 20 | 32 31 2d c4 d2 cf 20 ef ee f1 f2 ee f0 ee ed ed e5 e3 ee 20 |
| 22 | 0x805FA12 | 20 | 32 32 2d c4 ee f0 ee e6 ed fb e5 20 f0 e0 e1 ee f2 fb 20 20 |
| 23 | 0x805FB9C | 20 | 32 33 2d cf ee e3 ee e4 ed fb e5 20 f3 f1 eb ee e2 e8 ff 20 |
| 24 | 0x805F3E9 | 20 | 32 34 2d ca ee eb e8 f7 e5 f1 f2 e2 ee 20 20 20 20 20 20 20 |
| 25 | 0x805F7AF | 20 | 32 35 2d c2 f0 e5 ec ff 20 ed e0 f7 e0 eb e0 20 e8 20 20 20 |
| 26 | 0x805F9FD | 20 | 32 36 2d c2 f0 e5 ec ff 20 ef e5 f0 e5 f1 ec e5 ed fb 20 20 |
| 27 | 0x805FA3C | 20 | 32 37 2d c2 f0 e5 ec ff 20 ee ea ee ed f7 e0 ed e8 ff 20 20 |
| 28 | 0x805F1F1 | 20 | 32 38 2d d2 e5 ea f3 f9 e5 e5 20 20 20 20 20 20 20 20 20 20 |

## Patch bytes

- Original formatter bytes: 51 1e 40 f2 f0 02 89 b2 c2 f2 00 02 20 44 52 f8 21 e0
- Fixed formatter bytes: 51 1e 4f f2 00 12 89 b2 c0 f6 00 02 20 44 52 f8 21 e0
- Changed code addresses: 0x8033F06, 0x8033F08, 0x8033F09, 0x8033F0C, 0x8033F0D