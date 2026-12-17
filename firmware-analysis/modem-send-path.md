# Modem command path evidence (2026)

## Command formatting and modem handoff

The 2026 image contains the command template `AT+CIPSEND=%u,%u` at `0x08062010`. Executable code constructs its address at `0x0804E328`:
- `MOVW R0,#0x2010` at `0x0804E328`
- `MOVT R0,#0x0806` at `0x0804E32C`
- The code calls `0x0804E800` at `0x0804E330`.

The `AT+CIPOPEN=%u,"TCP","%s",%u` template is at `0x08061FF4`. Its address is constructed at `0x0804E448`/`0x0804E44C`, and the code calls `0x0804E800` from `0x0804E47E`.

The `AT+CIPSTART=%u,"TCP","%s","%u"` template is at `0x08061DD1`; its address is constructed at `0x0804E4F4`/`0x0804E4F8`.

Function `0x0804E800` contains the debug text `TX: ` and calls lower-level helpers, so it is a modem-command transmission/dispatch routine. This identifies the modem command handoff used by the CIPSEND/CIPOPEN code.

## Relation to the NAVSCR/NDTP path

The NDTP task handler at `0x08043710` calls the builder `0x08034004` at `0x080437AE`. The builder calls NAVSCR formatter `0x08033EF8` at `0x08034194`. The task handler also calls helper `0x08044E24` at `0x080437DC`.

The static call graph has not yet established that the buffer produced by `0x08034004` is the same buffer later passed to the CIPSEND command path. The missing link is likely a queue/socket-buffer state transition between the NDTP task and the modem command dispatcher. It must be traced before claiming that the formatted message reaches the modem.

## Diagnostic implication

The modem command implementation is present in the 2026 firmware; the problem is not simply that the build lacks a CIPSEND/CIPOPEN implementation. The next check is the data/queue handoff from the NDTP builder/task to the modem command dispatcher, along with the runtime validity of the pointer array at `0x200000F0`.

## Proven NDTP buffer registration into the CIPSEND send descriptor

- NDTP object base is `0x20014EB8`. Task handler `0x08043710` receives it in R0 and calls builder `0x08034004` in the `bin==2` branch at `0x080437AE`.
- Builder constructs its output record beginning at `object+0x1B8` (`0x0803406A..0x08034076`) and includes MSG byte `[object+0x5DE]` in the formatter arguments (`0x08034032..0x08034038`).
- In the same NDTP owner/state-machine, `0x0804E300` computes payload pointer `object+0x1BA`; `0x0804E308` stores that pointer together with R2 length at `object+0x1A4/+0x1A8` using `STRD`.
- `0x0804E320` reloads the stored length from `[object+0x1A8]`; `0x0804E324..0x0804E330` calls `0x0804E800` with the `AT+CIPSEND=%u,%u` template at `0x08062010`.
- This establishes a static buffer/length handoff from the NDTP record area to the CIPSEND send descriptor. It does not prove runtime branch execution, UART completion, modem acceptance, or server receipt.