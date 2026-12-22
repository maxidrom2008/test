"""Windows USB-serial voice assistant bridge.

The device must implement docs/protocol.md. Heavy optional dependencies are
loaded only when their corresponding pipeline stage is used.
"""
from __future__ import annotations

import argparse
from array import array
import sys
import io
import json
import logging
import subprocess
import tempfile
import time
import wave
from pathlib import Path

try:
    from host.protocol import (
        AUDIO_IN, AUDIO_OUT, EVENT, MAX_PAYLOAD, STATUS, TEXT,
        HEADER, MAGIC, encode_frame,
    )
except ModuleNotFoundError:  # supports: python host/assistant.py
    from protocol import (
        AUDIO_IN, AUDIO_OUT, EVENT, MAX_PAYLOAD, STATUS, TEXT,
        HEADER, MAGIC, encode_frame,
    )

EVENT_RECORD_START = 1
EVENT_RECORD_STOP = 2


class RecordingTooLongError(ValueError):
    """Raised when incoming audio exceeds the configured recording limit."""


def append_recording_audio(buffer: bytearray, payload: bytes, cfg: dict):
    """Append PCM16 audio without allowing an unbounded recording buffer."""
    sample_rate = int(cfg["sample_rate"])
    max_seconds = float(cfg.get("max_recording_seconds", 60))
    if sample_rate <= 0 or max_seconds <= 0:
        raise ValueError("sample_rate and max_recording_seconds must be positive")
    max_bytes = int(sample_rate * 2 * max_seconds)
    if len(buffer) + len(payload) > max_bytes:
        buffer.clear()
        raise RecordingTooLongError(
            f"recording exceeds configured limit of {max_seconds:g} seconds"
        )
    buffer.extend(payload)


def read_exact(port, count: int) -> bytes:
    """Read exactly count bytes or fail when the serial port times out."""
    if count < 0:
        raise ValueError("byte count must not be negative")
    data = bytearray()
    while len(data) < count:
        chunk = port.read(count - len(data))
        if not chunk:
            raise TimeoutError(
                f"serial read timed out after {len(data)} of {count} bytes"
            )
        data.extend(chunk)
    return bytes(data)


def read_frame(port):
    """Read one framed packet, resynchronizing after arbitrary noise."""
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


def read_device_frame(port):
    """Return a frame, None on an idle timeout, or fail on a lost USB port."""
    try:
        return read_frame(port)
    except TimeoutError:
        if not getattr(port, "is_open", True):
            raise ConnectionError("USB serial port was disconnected")
        return None


def send_frame(port, packet_type: int, seq: int, payload: bytes):
    port.write(encode_frame(packet_type, seq, payload))
    port.flush()


def pcm_to_wav(pcm: bytes, sample_rate: int) -> bytes:
    if len(pcm) % 2:
        raise ValueError("PCM16 data must contain an even number of bytes")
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
            str(wav_path), language=cfg.get("language", "ru"), vad_filter=True
        )
        return " ".join(segment.text.strip() for segment in segments).strip()
    finally:
        wav_path.unlink(missing_ok=True)


def ask_lm_studio(text: str, cfg: dict) -> str:
    import requests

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
    try:
        answer = response.json()["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise RuntimeError("LM Studio returned an invalid chat completion") from exc
    if not isinstance(answer, str) or not answer.strip():
        raise RuntimeError("LM Studio returned an empty assistant response")
    return answer.strip()


def resample_pcm16(pcm: bytes, source_rate: int, target_rate: int) -> bytes:
    """Linear-resample mono little-endian PCM16 to the device sample rate."""
    if len(pcm) % 2:
        raise ValueError("PCM16 data must contain an even number of bytes")
    if source_rate <= 0 or target_rate <= 0:
        raise ValueError("sample rates must be positive")
    if source_rate == target_rate or not pcm:
        return pcm
    samples = array("h")
    samples.frombytes(pcm)
    if sys.byteorder != "little":
        samples.byteswap()
    output_count = max(1, round(len(samples) * target_rate / source_rate))
    output = array("h")
    for index in range(output_count):
        position = index * source_rate / target_rate
        left = min(int(position), len(samples) - 1)
        right = min(left + 1, len(samples) - 1)
        fraction = position - left
        value = round(samples[left] + (samples[right] - samples[left]) * fraction)
        output.append(max(-32768, min(32767, value)))
    if sys.byteorder != "little":
        output.byteswap()
    return output.tobytes()


def synthesize_piper(text: str, cfg: dict) -> bytes:
    """Ask Piper to write a WAV file, then return its mono PCM16 samples."""
    with tempfile.TemporaryDirectory(prefix="rp2350-piper-") as directory:
        output_wav = Path(directory) / "speech.wav"
        command = [
            cfg["piper_executable"], "--model", cfg["piper_model"],
            "--output_file", str(output_wav),
        ]
        if cfg.get("piper_config"):
            command += ["--config", cfg["piper_config"]]
        subprocess.run(
            command, input=text.encode("utf-8"), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=True, timeout=180,
        )
        if not output_wav.is_file():
            raise RuntimeError("Piper did not create its output WAV file")
        with wave.open(str(output_wav), "rb") as wav:
            if wav.getnchannels() != 1 or wav.getsampwidth() != 2:
                raise RuntimeError("Piper output must be mono 16-bit PCM WAV")
            pcm = wav.readframes(wav.getnframes())
            return resample_pcm16(pcm, wav.getframerate(), int(cfg["sample_rate"]))


def send_text(port, seq: int, text: str):
    """Send UTF-8 text in frames that each contain complete code points."""
    chunk = bytearray()
    for character in text:
        encoded = character.encode("utf-8")
        if len(encoded) > MAX_PAYLOAD:
            raise ValueError("MAX_PAYLOAD is too small for a UTF-8 code point")
        if chunk and len(chunk) + len(encoded) > MAX_PAYLOAD:
            send_frame(port, TEXT, seq, bytes(chunk))
            seq = (seq + 1) & 0xFFFF
            chunk.clear()
        chunk.extend(encoded)
    if chunk:
        send_frame(port, TEXT, seq, bytes(chunk))
        seq = (seq + 1) & 0xFFFF
    return seq


def send_audio(port, seq: int, pcm: bytes):
    if len(pcm) % 2:
        raise ValueError("PCM16 data must contain an even number of bytes")
    chunk_size = MAX_PAYLOAD - (MAX_PAYLOAD % 2)
    for start in range(0, len(pcm), chunk_size):
        send_frame(port, AUDIO_OUT, seq, pcm[start:start + chunk_size])
        seq = (seq + 1) & 0xFFFF
    return seq


def run_device_session(port, model, cfg):
    """Process device packets until the serial transport is disconnected."""
    seq = 0
    audio_buffer = bytearray()
    recording = False
    logging.info("Waiting for device packets")
    while True:
        frame = read_device_frame(port)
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
                seq = (seq + 1) & 0xFFFF
            elif event == EVENT_RECORD_STOP:
                recording = False
                logging.info("Recording stopped; %d bytes", len(audio_buffer))
                if not audio_buffer:
                    continue
                try:
                    recognized = transcribe(model, bytes(audio_buffer), cfg)
                    if not recognized:
                        send_frame(port, STATUS, seq, "Не расслышал речь".encode())
                        seq = (seq + 1) & 0xFFFF
                        continue
                    logging.info("Recognized: %s", recognized)
                    seq = send_text(port, seq, recognized)
                    answer = ask_lm_studio(recognized, cfg)
                    logging.info("Assistant: %s", answer)
                    seq = send_text(port, seq, answer)
                    seq = send_audio(port, seq, synthesize_piper(answer, cfg))
                    send_frame(port, STATUS, seq, "Готово".encode())
                    seq = (seq + 1) & 0xFFFF
                except Exception:
                    if not getattr(port, "is_open", True):
                        raise ConnectionError("USB serial port was disconnected")
                    logging.exception("Conversation pipeline failed")
                    send_frame(port, STATUS, seq, "Ошибка обработки — смотри лог ПК".encode())
                    seq = (seq + 1) & 0xFFFF
        elif packet_type == AUDIO_IN and recording:
            try:
                append_recording_audio(audio_buffer, payload, cfg)
            except RecordingTooLongError:
                recording = False
                logging.warning("Recording stopped: configured duration limit exceeded")
                send_frame(port, STATUS, seq, "Запись слишком длинная".encode())
                seq = (seq + 1) & 0xFFFF


def main():
    import serial
    from faster_whisper import WhisperModel

    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="host/config.json")
    args = parser.parse_args()
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    logging.info("Loading Whisper model %s", cfg["whisper_model"])
    model = WhisperModel(
        cfg["whisper_model"], device=cfg.get("whisper_device", "cpu"),
        compute_type=cfg.get("whisper_compute_type", "int8"),
    )
    port_name = cfg["serial_port"]
    baud = int(cfg.get("serial_baud", 115200))
    reconnect_delay = max(0.1, float(cfg.get("serial_reconnect_delay", 2.0)))
    logging.info("Connecting to %s", port_name)

    while True:
        try:
            with serial.Serial(port_name, baud, timeout=0.25) as port:
                logging.info("USB serial connected on %s", port_name)
                run_device_session(port, model, cfg)
        except (serial.SerialException, OSError, ConnectionError) as exc:
            logging.warning(
                "USB serial connection lost (%s); retrying in %.1f seconds",
                exc, reconnect_delay,
            )
            time.sleep(reconnect_delay)


if __name__ == "__main__":
    main()
