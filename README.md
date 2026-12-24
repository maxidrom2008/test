# RP2350 V2 Voice Assistant

Experimental voice-assistant firmware and Windows host for the **Waveshare RP2350-Touch-AMOLED-1.8 V2**.

The intended pipeline is:
1. CST820 touch starts/stops a recording session.
2. RP2350 streams mono PCM16 audio at 16 kHz to a Windows PC over USB CDC.
3. The host transcribes with faster-whisper, sends text to an OpenAI-compatible LM Studio endpoint, and synthesizes speech with Piper.
4. The host sends recognized/assistant text and PCM16 audio back to the device.
5. The RP2350 displays status on the CO5300 AMOLED and plays audio through the ES8311 codec.

## Hardware target
- MCU: RP2350
- Display: CO5300AF-05, 368 × 448, QSPI
- Touch: CST820
- Audio codec: ES8311

**Important:** this repository targets board revision V2. Do not copy the V1 SH8601/FT3168 drivers or pin assumptions without checking them against V2 sources.

## Current implementation
- USB CDC binary framing and incremental C parser.
- CST820 I²C polling and touch start/stop events (experimental).
- Experimental CO5300 initialization and color test pattern.
- Windows host pipeline: faster-whisper → LM Studio → Piper.
- Python protocol helpers and host-side tests.
- Bounded host recording buffer and bounded device playback queue.

## Not yet complete
- RP2350 V2 GPIO mapping and panel/touch behavior still need physical confirmation.
- Microphone capture and AUDIO_IN production are not implemented.
- ES8311 I²S configuration, DMA capture/playback and amplifier routing are not implemented.
- Device-side display text/status rendering is not implemented.
- The current AUDIO_OUT ring is only a queue; it is not yet played by the codec.

A successful CI build is not evidence that the hardware path works. See [plan.md](plan.md), [hardware notes](docs/hardware-v2.md), and the [bring-up checklist](docs/bring-up-checklist.md) for staged work and verification boundaries.

## Build and test
### Windows host
Python 3.11 is used in CI:
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r host/requirements.txt
python -m pip install -r host/requirements-dev.txt
python -m pytest -q
```

Copy host/config.example.json to host/config.json, then set the COM port, LM Studio model/API URL, and Piper executable/model paths. Start the host with:
```powershell
python host/assistant.py --config host/config.json
```

### RP2350 firmware
Install Pico SDK 2.x, CMake, Ninja, and the ARM GNU toolchain. Set PICO_SDK_PATH, then:
```powershell
cmake -S firmware -B firmware/build -G Ninja
cmake --build firmware/build
```
The UF2 is generated at firmware/build/voice_assistant.uf2.

## USB protocol
The binary packet format and message types are documented in [docs/protocol.md](docs/protocol.md). Do not open the same USB CDC port in a text terminal while the host assistant is connected: the CDC stream carries framed binary packets only.
