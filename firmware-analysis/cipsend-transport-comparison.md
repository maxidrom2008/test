# CIPSEND transport comparison: 2025 vs 2026

## 2025

- CIPSEND command template: `AT+CIPSEND=%u,%u` at `0x08056D34`.
- Code constructs the template address at `0x08044B5C`/`0x08044B60`.
- The CIPSEND branch calls modem TX helper `0x08044F10` at `0x08044B68`.
- The helper contains the diagnostic string `TX: `.

## 2026

- CIPSEND command template: `AT+CIPSEND=%u,%u` at `0x08062010`.
- Code constructs the template address at `0x0804E328`/`0x0804E32C`.
- The CIPSEND branch calls modem TX helper `0x0804E800` at `0x0804E330`.
- The helper also contains the diagnostic string `TX: `.

## Conclusion

The modem command path was relocated and rebuilt, but the basic CIPSEND-to-TX-helper relationship exists in both images. This makes a completely missing CIPSEND implementation in 2026 unlikely.

This does not prove that the NDTP/NAVSCR payload is queued to this path, nor that the CIPSEND branch is reached for the affected message. The outstanding investigation remains the handoff from the NDTP task/builder to the modem socket buffer and the validity of the 2026 RAM pointer table.
