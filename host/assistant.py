"""Windows USB-serial voice assistant bridge.

Requires a device implementing docs/protocol.md. This script is a host-side
starter implementation; it cannot communicate with the current firmware
skeleton until audio/touch drivers and packet transport are implemented.
"""
from __future__ import annotations

import argparse
import io
import json
import logging
import struct
import subprocess
import tempfile
import wave
from pathlib import Path

import requests
import serial
from faster_whisper import WhisperModel

MAGIC = b"VA"
HEADER = struct.Struct("<2sBHI")
EVENT = 0x01
AUDIO_IN = 0x02
AUDIO_OUT = 0x03
TEXT = 0x04
STATUS = 0x05
EVENT_RECORD_START = 1
EVENT_RECORD_STOP = 2
MAX_PAYLOAD = 4096


def read_exact(port: serial.Serial, count: int) -> bytes:
    data = bytearray()
    while len(data) < count:
        chunk = port.read(count - len(data))
        if not chunk:
            continue
        data.extend(chunk)
    return bytes(data)


def read_frame(port: serial.Serial):
    # Scan for magic to recover from a byte lost during reconnect.
    window = bytearray()
    while True:
        window.extend(read_exact(port, 1))
        if len(window) > 2:
            del window[0]
        if bytes(window) == MAGIC:
            break
    rest = read_exact(port, HEADER.size - 2)
    _, packet_type, seq, length = HEADER.unpack(MAGIC + rest)
    if length > MAX_PAYLOAD:
        logging.warning("Rejecting oversized frame: %d", length)
        return None
    return packet_type, seq, read_exact(port, length)


def send_frame(port: serial.Serial, packet_type: int, seq: int, payload: bytes):
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("payload exceeds protocol maximum")
    port.write(HEADER.pack(MAGIC, packet_type, seq & 0xFFFF, len(payload)))
    port.write(payload)
    port.flush()


def pcm_to_wav(pcm: bytes, sample_rate: int) -> bytes:
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(sample_rate)
        wav.writeframes(pcm)
    return buf.getvalue()


def transcribe(model, pcm: bytes, cfg: dict) -> str:
    wav_data = pcm_to_wav(pcm, int(cfg["sample_rate"]))
    with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
        tmp.write(wav_data)
        wav_path = Path(tmp.name)
    try:
        segments, _ = model.transcribe(
            str(wav_path),
            language=cfg.get("language", "ru"),
            vad_filter=True,
        )
        return " ".join(segment.text.strip() for segment in segments).strip()
    finally:
        wav_path.unlink(missing_ok=True)


def ask_lm_studio(text: str, cfg: dict) -> str:
    url = cfg["lm_studio_base_url"].rstrip("/") + "/chat/completions"
    payload = {
        "model": cfg["lm_studio_model"],
        "messages": [
            {"role": "system", "content": cfg.get("system_prompt", "You are a helpful assistant.")},
            {"role": "user", "content": text},
        ],
        "temperature": 0.6,
    }
    response = requests.post(url, json=payload, timeout=180)
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"].strip()


def synthesize_piper(text: str, cfg: dict) -> bytes:
    command = [cfg["piper_executable"], "--model", cfg["piper_model"], "--output_file", "-"]
    if cfg.get("piper_config"):
        command += ["--config", cfg["piper_config"]]
    result = subprocess.run(
        command, input=text.encode("utf-8"), stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, check=True, timeout=180,
    )
    with wave.open(io.BytesIO(result.stdout), "rb") as wav:
        if wav.getnchannels() != 1 or wav.getsampwidth() != 2:
            raise RuntimeError("Piper output must be mono 16-bit PCM WAV")
        return wav.readframes(wav.getnframes())


def send_text(port, seq: int, text: str):
    data = text.encode("utf-8")
    for start in range(0, len(data), MAX_PAYLOAD):
        send_frame(port, TEXT, seq, data[start:start + MAX_PAYLOAD])
        seq += 1
    return seq


def send_audio(port, seq: int, pcm: bytes):
    # Keep chunks even-sized for PCM16.
    chunk_size = MAX_PAYLOAD - (MAX_PAYLOAD % 2)
    for start in range(0, len(pcm), chunk_size):
        send_frame(port, AUDIO_OUT, seq, pcm[start:start + chunk_size])
        seq += 1
    return seq


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="host/config.json")
    args = parser.parse_args()
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    logging.info("Loading Whisper model %s", cfg["whisper_model"])
    model = WhisperModel(
        cfg["whisper_model"],
        device=cfg.get("whisper_device", "cpu"),
        compute_type=cfg.get("whisper_compute_type", "int8"),
    )
    seq = 0
    audio_buffer = bytearray()
    recording = False
    logging.info("Opening %s", cfg["serial_port"])

    with serial.Serial(cfg["serial_port"], int(cfg.get("serial_baud", 115200)), timeout=0.25) as port:
        logging.info("Waiting for device packets")
        while True:
            frame = read_frame(port)
            if frame is None:
                continue
            packet_type, _, payload = frame
            if packet_type == EVENT and payload:
                event = payload[0]
                if event == EVENT_RECORD_START:
                    audio_buffer.clear()
                    recording = True
                    logging.info("Recording started")
                    send_frame(port, STATUS, seq, "Слушаю…".encode())
                    seq += 1
                elif event == EVENT_RECORD_STOP:
                    recording = False
                    logging.info("Recording stopped; %d bytes", len(audio_buffer))
                    if not audio_buffer:
                        continue
                    try:
                        recognized = transcribe(model, bytes(audio_buffer), cfg)
                        if not recognized:
                            send_frame(port, STATUS, seq, "Не расслышал речь".encode())
                            seq += 1
                            continue
                        logging.info("Recognized: %s", recognized)
                        seq = send_text(port, seq, recognized)
                        answer = ask_lm_studio(recognized, cfg)
                        logging.info("Assistant: %s", answer)
                        seq = send_text(port, seq, answer)
                        pcm = synthesize_piper(answer, cfg)
                        seq = send_audio(port, seq, pcm)
                        send_frame(port, STATUS, seq, "Готово".encode())
                        seq += 1
                    except Exception:
                        logging.exception("Conversation pipeline failed")
                        send_frame(port, STATUS, seq, "Ошибка обработки — смотри лог ПК".encode())
                        seq += 1
            elif packet_type == AUDIO_IN and recording:
                audio_buffer.extend(payload)


if __name__ == "__main__":
    main()
