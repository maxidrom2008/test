# План работ и текущее состояние

## Цель
Waveshare RP2350-Touch-AMOLED-1.8 V2: USB CDC PCM16 mono 16 kHz → Windows faster-whisper → LM Studio → Piper → PCM playback via ES8311. UI: CO5300AF-05 + CST820.

## Подтверждено пользователем
- Плата V2: CO5300AF-05, CST820, QSPI, 368×448.
- Исправленный UF2 загружается; экран показывает зелёный кадр.
- Справа есть вертикальная полоса более тёмного зелёного оттенка. Причина пока не определена.

## Реализовано в репозитории
- Windows host pipeline: serial framing, faster-whisper, LM Studio, Piper, reconnect and bounded recording.
- Python framing codec and tests.
- C incremental frame parser and native tests.
- USB CDC binary framing transport integrated into firmware; no text logs are sent over the binary endpoint.
- Device sends EVENT start/stop when touch toggles the recording state.
- Device accepts TEXT, STATUS and AUDIO_OUT frames; PCM16 output is buffered in a bounded 32 KiB ring for the future codec/DMA stage.
- Experimental CO5300 init/fill/color pattern and CST820 polling.

## Не завершено
1. Confirm exact V2 RP2350 GPIO mapping from vendor sources.
2. Validate CO5300 QSPI electrical protocol, panel offsets and timing on hardware. The pixel stream command was corrected from 0x3C to 0x2C (RAMWR), matching the reference RP2350 QSPI implementation. A 16-column X offset was added based on the first-party Waveshare V2 368×448 CO5300 example for ESP32-S3; confirm this shared-panel offset on the RP2350 V2.
3. Validate CST820 ID, press/release behavior, orientation and debounce.
4. Add PCM microphone capture and AUDIO_IN streaming. The USB transport now exposes a chunked PCM16 AUDIO_IN sender, and firmware performs a read-only ES8311 I²C ID probe.
5. Verify ES8311 address/configuration, I2S clocks, amplifier routing and DMA.
6. Consume AUDIO_OUT ring via ES8311 playback; add backpressure/flow control.
7. Render text/status on display after the panel driver is stable.
8. End-to-end Windows integration and long-duration soak tests.

## Known limitations
- Touch currently emits start/stop control events but does not yet capture microphone PCM; therefore the Windows ASR/LLM/TTS chain cannot complete end-to-end.
- AUDIO_OUT is buffered but not played until ES8311/I2S is implemented.
- GPIO mapping remains provisional; V1 SH8601/FT3168 sources must not be copied to V2.
- A successful CI build is not proof of hardware operation.
- Do not ask for intermediate board tests before the software stages are complete.
- Git updates use base tree, parent SHA and expected ref SHA; never force-push.
