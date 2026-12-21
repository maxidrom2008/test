# Bring-up checklist

This is the staged order for implementation and validation. Do not combine all peripherals into the first flash.

## Stage A — compile and USB

- [ ] CI builds the Pico SDK diagnostic UF2.
- [ ] Flash only the diagnostic UF2.
- [ ] Confirm USB CDC COM port appears after boot.
- [ ] Confirm serial log is stable after unplug/replug.

## Stage B — V2 touch

- [ ] Confirm the V2 board's exact GPIO mapping against Waveshare's V2 source package/schematic.
- [ ] Confirm CST820 address, reset polarity, interrupt polarity and register map.
- [ ] Verify raw register reads and touch down/move/up on the actual board.
- [ ] Calibrate coordinate orientation and display offsets.

## Stage C — display

- [ ] Integrate the CO5300AF-05 V2 initialization sequence, not SH8601 V1 code.
- [ ] Confirm QSPI PIO timings, pixel format, rotation and full-screen fill.
- [ ] Draw idle/recording/thinking/speaking screens.

## Stage D — audio

- [ ] Integrate ES8311 I2C configuration and I2S clocks from the RP2350 V2 reference.
- [ ] Verify microphone capture to a PC WAV file.
- [ ] Verify mono PCM16 16 kHz speaker playback.
- [ ] Add ring buffers and backpressure.

## Stage E — voice pipeline

- [ ] Connect USB framing to firmware.
- [ ] Test Whisper transcription.
- [ ] Test LM Studio chat completion.
- [ ] Test Piper output format and playback.
- [ ] Run repeated end-to-end sessions and soak test.

## Current known limitation

The official Waveshare wiki currently indexed by search describes the original SH8601/FT3168 hardware, while the owner supplied the V2.0 panel table (CO5300AF-05/CST820). Do not treat the currently published V1 driver bundle as V2-compatible. The present CST820 code is experimental and needs validation against a V2-specific Waveshare source package and physical hardware.
