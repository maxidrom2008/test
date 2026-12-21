# Hardware notes — Waveshare RP2350-Touch-AMOLED-1.8 V2

## Confirmed V2 panel data

The owner supplied the Waveshare V2.0 parameter table (updated 2026-11-24):

| Item | V2 value |
|---|---|
| Display | 1.8-inch AMOLED |
| Resolution | 368 × 448 |
| Display interface | QSPI |
| Display controller | CO5300AF-05 |
| Touch controller | CST820 |

The indexed RP2350 product/wiki page still describes the original SH8601/FT3168 revision. Do not copy its panel or touch driver unchanged onto V2.

## Provisional RP2350 board wiring

The public RP2350 1.8-inch implementation documents this pin map: QSPI CS=GP9, CLK=GP10, D0..D3=GP11..14, panel reset=GP15, panel power enable=GP17; I2C1 SDA=GP6/SCL=GP7; touch reset=GP5 and INT=GP4. That implementation identifies the touch chip as FT3168, so the pin map is a strong board-layout reference but still needs confirmation against the exact V2 schematic/demo.

## V2 touch implementation

Waveshare's first-party ESP32-S3 board repository has a separate V2 Arduino example set for CO5300/CST820. Its touch source retains the CST816x driver/API name but documents the V2 controller as CST820 and uses address 0x15, ID register 0xA7, gesture/finger/X/Y registers 0x01..0x06, interrupt-mode register 0xFA and gesture-pulse mode 0x10. The RP2350 driver now follows that published register contract and reset timing. This is a register-level reference from the ESP32-S3 V2 example, not a Waveshare RP2350 V2 driver; coordinate orientation and actual response still require a physical test.

## Display

The Waveshare ESP32-S3 V2 Arduino example includes a CO5300 driver and a compact initialization sequence (sleep-out, SPI mode, 16-bit pixel format 0x55, display-on and brightness). The RP2350 requires its own QSPI/PIO transport and correct CO5300AF-05 panel configuration. The V1 SH8601 initialization must not be reused. The current RP2350 diagnostic firmware now contains a first CO5300 QSPI init/fill implementation and paints a solid green test frame. It has not yet been validated on the physical V2 panel; treat it as a bring-up target, not a finished display/UI driver.

## Audio

The board contains an ES8311 audio codec, onboard microphone and speaker/amplifier path. Exact V2 I2S clocks, format, codec routing, microphone gain and amplifier enable must be verified before implementing capture/playback.

## Mandatory verification before release

- [ ] Compare the provisional GPIO map against the exact V2 RP2350 schematic/demo.
- [ ] Confirm CST820 ID, touch events and coordinate orientation on physical V2.
- [ ] Port CO5300 initialization and QSPI/PIO transfer path to RP2350.
- [ ] Confirm ES8311 clock tree, sample format, microphone and speaker routes.
- [ ] Implement USB CDC packet RX/TX in firmware and test sustained throughput.
- [ ] Test complete audio round-trip on the physical V2 board.
