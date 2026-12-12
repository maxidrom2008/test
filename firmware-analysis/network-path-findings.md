# Network and protocol evidence from static scan

## Confirmed observations

- Both builds contain the modem command templates `AT+CIPOPEN=%u,"TCP","%s",%u` and `AT+CIPSEND=%u,%u`, as well as `CIPOPEN`/`CIPSEND` response tokens. This establishes that both images include the same broad modem command vocabulary; it does not prove that the corresponding send path is reached at runtime.
- Both builds contain the same NAVSCR QUERY and ANSWER XML templates. The 2026 QUERY formatter at `0x08033EF8` constructs the RAM table base `0x200000F0` with `MOVW R2,#0x00F0` at `0x08033F06` and `MOVT R2,#0x2000` at `0x08033F0C`, then indexes it by `message_code - 1` and loads a pointer from `[R2, R1, LSL #2]`.
- In the 2025 image, the corresponding formatter at `0x08038B4C` indexes the Flash-resident table beginning at `0x080518A4`, with 16-byte entries and pointer fields at offsets `+8` and `+12`.
- The 2026 image contains the additional strings `10.77.205.123` and `10.78.205.123` at `0x08061F07` and `0x08061F15`. A Flash data structure at `0x0805E810` references both strings. Their role has not yet been established; they are a lead to trace, not proof that the server endpoint changed.
- The 2026 image contains `egts_auth_imei`, `egts_auth_vin`, `egts_point_rfid`, `egts_point_temper`, `egts_point_diag`, and `egts_point_disp`, as well as `NDTP TX`, `NDTP RX`, and `NdtpSendPackType`. The 2025 image does not contain these strings. This establishes added protocol/configuration code, but does not by itself prove that NAVSCR messages are carried inside EGTS.

## Address and startup comparison

- The first `0x200` bytes at `0x08000000` are identical in both images.
- The 256-byte window at `0x0800147C` is identical in both images.
- The only exact byte sequence `F0 00 00 20` found by the initial raw scan in 2026 is embedded in a non-code text/data region, not a standalone pointer literal. The table address is instead established by the MOVW/MOVT instruction pair described above. Do not treat the raw byte occurrence as an initialized pointer.

## Current diagnosis

The proven architectural change is that the 2026 formatter obtains message text through a RAM pointer table at `0x200000F0`, whereas 2025 obtains it through a Flash table. The remaining decisive question is how the 2026 RAM table is populated and whether its entries are valid at the time `0x08033EF8` runs. The network endpoint strings also need cross-reference tracing before they can be blamed.

No patch has been made. A patch must wait until the table initialization and actual send call path are established.
