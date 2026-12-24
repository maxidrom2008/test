# Firmware build notes — RP2350 V2 bring-up

The current firmware has a USB CDC binary framing transport, CST820 touch polling, and an experimental CO5300 display path. It is not yet a complete voice assistant: microphone capture and ES8311 speaker playback are still pending hardware-specific work.

## Build on Windows

Install Raspberry Pi Pico SDK 2.x, CMake, Ninja and the ARM GNU toolchain. Set:

```powershell
$env:PICO_SDK_PATH = "C:/path/to/pico-sdk"
cmake -S firmware -B firmware/build -G Ninja
cmake --build firmware/build
```

The UF2 should be at `firmware/build/voice_assistant.uf2`.

## USB CDC protocol

The firmware uses the Pico SDK USB stdio CDC endpoint as a raw byte stream. Do not open it in a text terminal while the host assistant is connected. Frames use the contract in `docs/protocol.md`.

Touch down/up toggles the recording state and sends EVENT packets. The host can return TEXT, STATUS and AUDIO_OUT frames. Incoming audio is held in a bounded 32 KiB ring buffer for the upcoming ES8311 playback driver; the current firmware does not yet play it.

## Hardware status

- CO5300AF-05 QSPI initialization and pattern are experimental and require panel validation.
- CST820 register access is based on the V2 controller reference; coordinate orientation/debounce require board validation.
- ES8311 microphone capture, I2S clocks, amplifier routing and DMA playback are not yet implemented.
- GPIO mapping remains provisional pending exact V2 RP2350 schematic/demo confirmation.
