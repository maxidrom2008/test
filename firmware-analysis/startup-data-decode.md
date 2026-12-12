# Startup RAM image reconstruction

- Startup descriptor: source 0x800EEF8, destination 0x20000000, output length 0x430, routine 0x80001E8.
- Reproduced the Thumb routine at 0x080001E8 instruction-for-instruction at the command/loop level.
- Commands processed: 112; compressed input consumed: 335 bytes; final destination: 0x20000430.
- NAVSCR RAM slots matching the corresponding Flash table +8 pointers: 0/28.

| Code | Initial RAM value | Expected Flash string pointer | Match |
|---:|---:|---:|:---:|
| 1 | 0x080011E3 | 0x0805F7EE | NO |
| 2 | 0x0800112F | 0x0805F674 | NO |
| 3 | 0x00000000 | 0x0805F5A2 | NO |
| 4 | 0x00000000 | 0x0805F47C | NO |
| 5 | 0x00000000 | 0x0805FD6C | NO |
| 6 | 0x00000000 | 0x0805FBFB | NO |
| 7 | 0x00000000 | 0x0805FB1E | NO |
| 8 | 0x20002CA8 | 0x0805FF13 | NO |
| 9 | 0x00000020 | 0x0805F881 | NO |
| 10 | 0x00000000 | 0x0805FA90 | NO |
| 11 | 0x08001A29 | 0x0805F620 | NO |
| 12 | 0x0800110D | 0x0805F491 | NO |
| 13 | 0x080011C5 | 0x0805F32C | NO |
| 14 | 0x08001121 | 0x0805FB87 | NO |
| 15 | 0x08001ACD | 0x0805F818 | NO |
| 16 | 0x08001ACB | 0x0805F857 | NO |
| 17 | 0x08001153 | 0x0805FBE6 | NO |
| 18 | 0x08001ADD | 0x0805F3BF | NO |
| 19 | 0x08001B07 | 0x0805F356 | NO |
| 20 | 0x080011E3 | 0x0805FAA5 | NO |
| 21 | 0x0800112F | 0x0805FB5D | NO |
| 22 | 0x00000000 | 0x0805FA12 | NO |
| 23 | 0x00000000 | 0x0805FB9C | NO |
| 24 | 0x08001C9D | 0x0805F3E9 | NO |
| 25 | 0x08001CC3 | 0x0805F7AF | NO |
| 26 | 0x08001C9F | 0x0805F9FD | NO |
| 27 | 0x08001C91 | 0x0805FA3C | NO |
| 28 | 0x08001E2B | 0x0805F1F1 | NO |

## Conclusion

The RAM range 0x200000F0..0x2000015F is part of the decompressed startup .data image, not a 28-entry string-pointer array. Its first entries contain executable-code addresses, zeros, and unrelated values. The NAVSCR formatter's RAM lookup therefore cannot produce the expected message strings from this region.

The corrected HEX uses a separate 28-entry pointer table in the unoccupied Flash gap at 0x0800F100. The original Flash string records remain unchanged.