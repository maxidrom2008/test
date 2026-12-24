# Source references

- [Waveshare RP2350-Touch-AMOLED-1.8 wiki](https://www.waveshare.com/wiki/RP2350-Touch-AMOLED-1.8) — indexed content describes the original SH8601/FT3168 variant; use the owner's supplied V2.0 parameter table for the V2 identity.
- [Waveshare RP2350 schematic PDF](https://files.waveshare.com/wiki/RP2350-Touch-AMOLED-1.8/RP2350-Touch-AMOLED-1.8.pdf) — board-level signal and component reference; confirm any V2-specific changes before relying on it.
- [Waveshare ESP32-S3-Touch-AMOLED-1.8 repository](https://github.com/waveshareteam/ESP32-S3-Touch-AMOLED-1.8) — first-party ESP32-S3 sources include separate V2 CO5300/CST820 Arduino examples. This is a reference for controller register behavior only; it is not RP2350 firmware.
- [Waveshare V2 CST816x-compatible touch header](https://github.com/waveshareteam/ESP32-S3-Touch-AMOLED-1.8/blob/main/examples/arduino-v2/libraries/Arduino_DriveBus/src/touch_chip/Arduino_CST816x.h) — register addresses and interrupt configuration used for the V2 CST820-compatible driver.
- [Waveshare V2 CO5300 driver](https://github.com/waveshareteam/ESP32-S3-Touch-AMOLED-1.8/blob/main/examples/arduino-v2/libraries/GFX_Library_for_Arduino/src/display/Arduino_CO5300.h) — command definitions and initialization table for the CO5300 family; bus transport is platform-specific.
- [RP2350 1.8-inch fluid-particles reference project](https://github.com/rbirkby/waveshare-touch-amoled-1.8-fluidparticles) — useful RP2350 QSPI/PIO and provisional GPIO reference; its RP2350 target identifies the original FT3168 touch variant, not V2.

- [Waveshare V2 Arduino CO5300 implementation](https://github.com/waveshareteam/ESP32-S3-Touch-AMOLED-1.8/blob/main/examples/arduino-v2/libraries/GFX_Library_for_Arduino/src/display/Arduino_CO5300.h) — source for the V2 CO5300 initialization table and register definitions. Only register values/command order are reused; the RP2350 PIO transport is separate.

- [Waveshare V2 HelloWorld panel setup](https://github.com/waveshareteam/ESP32-S3-Touch-AMOLED-1.8/blob/main/examples/arduino-v2/examples/01_HelloWorld/01_HelloWorld.ino) — first-party 368×448 CO5300 constructor passes `col_offset1=16`; used as a panel-level reference, not as an RP2350 GPIO/transport source.
