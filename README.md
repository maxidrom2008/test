# GD32F450 firmware comparison

Repository for analysis of two Intel HEX firmware builds:

- `ASN_GD32F450_rev95_2025-07-14.hex` — reported working build.
- `ASN_GD32F450_rev95_2026-11-09.hex` — build reported not to deliver driver-to-dispatcher formal messages.

## Current evidence (static analysis notes; not a confirmed root cause)

### Older build
- NAVSCR QUERY formatter: `0x08038B4C`.
- Message text is assembled from two strings referenced by entries in the Flash table at `0x080518A4` (entries are 16 bytes; pointers at offsets +8 and +12).
- The resulting NAVSCR data is placed in a custom frame using sync word `0x7E7E`; packet builder identified at `0x08046E50`.

### Newer build
- NAVSCR QUERY formatter: `0x08033EF8`.
- It indexes a RAM pointer table at `0x200000F0` using `message_code - 1`, then supplies the selected pointer as the `%s` argument to the template at `0x08062230`.
- The NAVSCR record is carried in a custom NDTP frame, record type `0x64`; packet-building path includes `0x08034004`, framing helper `0x08033E50`, and finalizer `0x08033F52`.
- Receive parser identified at `0x0804ECB0`.

## Important caveats

The RAM contents at `0x200000F0` cannot be inferred merely by reading the Intel HEX file. The startup copy/zero-init process and all runtime writers to this table must be traced before deciding whether its entries are invalid.

The static work recorded so far does **not** yet prove:
- that the RAM pointer table is uninitialized or contains invalid pointers;
- that a completed NDTP frame reaches the modem socket-send routine;
- that the server receives or rejects the frame;
- that a server response/acknowledgement is mishandled;
- that the NAVSCR message is transported as a standard EGTS packet.

Therefore no firmware patch is proposed in this report. A patch must wait until the cause is established and the modified image can be checked against the original.

## Required next analysis

1. Trace initialization and every writer of `0x200000F0`; establish the pointer table's intended layout and contents.
2. Trace the new-build call chain from `0x08034004` through the actual modem send routine and the send-result callback.
3. Map incoming NDTP record handling to the outbound queue/sequence state and determine acknowledgement semantics.
4. Compare the old and new connection setup, destination host/port, payload length, CRC, and send conditions.
5. Only then create a minimal patch, preserve both originals, and validate Intel HEX record checksums and address coverage.

## Confidentiality

This repository was explicitly requested by the owner to remain public. Firmware images can contain device identifiers, server addresses, credentials, or other sensitive configuration. Review the repository contents before sharing it further.
