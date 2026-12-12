# 2026 NAVSCR/NDTP call-path evidence

The following edges were recovered by decoding Thumb-2 BL instructions in the HEX image. They are static call references, not proof that a particular branch executes at runtime.

## Proven call edges

- Task/state handler at `0x08043710` calls the NDTP packet builder `0x08034004` from `0x080437AE`.
- The same handler calls `0x08033F78` from `0x08043820` in a separate branch.
- The builder `0x08034004` calls the NAVSCR QUERY formatter `0x08033EF8` from `0x08034194`.
- The formatter calls CRC routine `0x0802D90C` from `0x08033F62`.
- The builder also calls frame/record helpers `0x08033E50`, `0x08033E30`, `0x08033DB0`, `0x08033C0C`, `0x08033C70`, `0x08033D26`, `0x08033E7E`, `0x08033E8C`, and `0x08033EA8` in different branches.
- The handler calls `0x08044E24` from `0x080437DC`; this helper itself calls `0x08020F0A` at `0x08044ED8`.

## What this tells us

The NAVSCR formatter is definitely integrated into the 2026 NDTP builder path: the task handler can call the builder, and the builder has a direct call to the formatter. The formatter's output is then used by packet/record helpers and a CRC routine.

The builder/task-handler call chain does not, by itself, identify the final modem socket-send function. The presence of `CIPSEND` strings is not enough to claim that the formatted record reaches the modem. The next step is to trace the queue/transport helper calls and identify the actual function that writes the prepared buffer to the modem driver.

## Important distinction

The 2026 formatter reads a pointer from RAM table `0x200000F0`. The current static analysis has not yet established who writes the 28 pointer entries, whether all entries are valid, or whether the relevant message code is in range. Therefore the RAM-table migration is a strong lead, but not yet a proven root cause.
