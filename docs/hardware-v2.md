# Hardware notes — Waveshare RP2350-Touch-AMOLED-1.8 V2

Source supplied by the owner: https://www.waveshare.com/wiki/RP2350-Touch-AMOLED-1.8

## Confirmed V2 panel data

| Item | V2 value |
|---|---|
| Display | 1.8-inch AMOLED |
| Resolution | 368 × 448 |
| Display interface | QSPI |
| Display controller | CO5300AF-05 |
| Touch controller | CST820 |

The owner explicitly confirmed the board is V2 and supplied the V2.0 wiki parameter table (updated 2026-11-24).

## Audio

The project plan assumes the board's ES8311 audio codec / microphone / speaker path, but its exact V2 wiring, I2S format, clocks, gain and supported sample rates must be verified against the matching Waveshare V2 demo source before implementing the driver.

## Mandatory verification before hardware build

- [ ] Obtain the V2-specific Waveshare demo package/source.
- [ ] Confirm RP2350 GPIO mapping for QSPI display, CST820 I2C/interrupt/reset, ES8311 I2C/I2S and amplifier enable.
- [ ] Confirm CST820 register/init sequence and touch coordinate orientation.
- [ ] Confirm CO5300AF-05 init sequence, QSPI mode, pixel format and rotation.
- [ ] Confirm ES8311 clock tree, sample format, microphone route and speaker output route.
- [ ] Test USB CDC enumeration and sustained throughput on Windows.
- [ ] Test capture/playback on the physical V2 board.

Do not copy V1 touch-controller code. The V2 touch controller is CST820.
