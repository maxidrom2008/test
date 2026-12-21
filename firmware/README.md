# Firmware build notes — V2 touch probe

This target is a **touch-controller diagnostic**, not yet the complete voice assistant firmware. It initializes the shared I2C bus and probes the V2 CST820 at 0x15, then prints touch coordinates over USB CDC.

## Build on Windows

Install Raspberry Pi Pico SDK 2.x, CMake, Ninja and the ARM GNU toolchain. Set:

```powershell
$env:PICO_SDK_PATH = "C:/path/to/pico-sdk"
cmake -S firmware -B firmware/build -G Ninja
cmake --build firmware/build
```

The UF2 should be at `firmware/build/voice_assistant.uf2`.

## Test

1. Hold BOOT, connect the board, then release BOOT.
2. Copy `voice_assistant.uf2` to the RPI-RP2 drive.
3. Open the new USB COM port in a serial terminal at 115200.
4. Touch the screen. The terminal should print `TOUCH:DOWN`, `TOUCH:MOVE`, and `TOUCH:UP` with coordinates.

If the touch controller does not respond, do not flash V1 firmware. Check the exact V2 board pinout and Waveshare demo.

## Remaining hardware work

- CO5300AF-05 V2 QSPI init sequence and UI drawing (not implemented; SH8601 code is V1-only).
- ES8311 microphone capture and speaker playback.
- USB packet protocol integration and flow control.
- Full device-side state machine and audio ring buffers.

The GPIO map is recorded in `src/board_v2.h`. It is based on a public hardware-tested RP2350 1.8-inch implementation for the shared board layout, but must be checked against the V2 vendor demo before panel/audio code is enabled.
