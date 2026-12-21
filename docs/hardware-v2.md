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

The owner supplied the V2.0 wiki parameter table (updated 2026-11-24). The currently indexed wiki page may still show V1 data in its extracted text; use the owner's V2 table for the revision identity.

## Provisional RP2350 board wiring

The repository `rbirkby/waveshare-touch-amoled-1.8-fluidparticles` documents a hardware-tested pin map for the RP2350 1.8-inch board layout: QSPI CS=GP9, CLK=GP10, D0..D3=GP11..14, panel reset=GP15, panel power enable=GP17; I2C1 SDA=GP6/SCL=GP7; touch reset=GP5 and INT=GP4. This reference was written for V1 SH8601/FT3168, so the pin map is a useful starting point, **not proof that all V2 wiring and sequences are identical**.

## V2 touch implementation

The firmware now probes CST820 at I2C address 0x15 and uses the CST816-family coordinate register layout as an initial compatibility implementation. This has not yet been confirmed against the Waveshare V2 firmware package or physical board. A successful build alone does not establish correct touch coordinates.

## Audio

The board contains an ES8311 audio codec, onboard microphone and speaker/amplifier path. Exact V2 I2S clocks, format, codec routing and PA enable must be verified before implementing capture/playback.

## Mandatory verification before release

- [ ] Compare the provisional GPIO map against the exact V2 schematic/demo.
- [ ] Confirm CST820 register layout, ID and coordinate orientation on hardware.
- [ ] Obtain CO5300AF-05 init sequence from V2 demo; do not reuse SH8601 init.
- [ ] Confirm ES8311 clock tree, sample format, microphone and speaker routes.
- [ ] Test USB CDC sustained throughput and packet flow on Windows.
- [ ] Build and test complete audio round-trip on the physical V2 board.
