# Firmware build notes

This is only the RP2350 USB-CDC bring-up skeleton. It does not yet initialize the V2 panel, touch controller or audio codec and is not a usable assistant image.

## Build environment

- Raspberry Pi Pico SDK 2.x with RP2350 support
- CMake and Ninja (or Make)
- ARM GNU embedded toolchain
- Set `PICO_SDK_PATH` to the SDK checkout

From this directory:

```powershell
$env:PICO_SDK_PATH = "C:/path/to/pico-sdk"
cmake -S . -B build -G Ninja
cmake --build build
```

The UF2 is emitted under `build/voice_assistant.uf2`. A successful compile only proves the minimal SDK skeleton builds; it does not prove board peripherals work.

Before adding V2 hardware code, import and inspect the official Waveshare V2 examples. Verify the exact GPIO map and peripheral init sequences rather than guessing pins from V1.
