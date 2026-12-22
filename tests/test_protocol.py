import sys
import types
import subprocess

import pytest

from host.protocol import (
    AUDIO_IN, HEADER, MAGIC, MAX_PAYLOAD, TEXT, StreamDecoder,
    decode_frame, encode_frame,
)
from host.assistant import (
    RecordingTooLongError, append_recording_audio, ask_lm_studio,
    pcm_to_wav, read_device_frame, read_exact, read_frame,
    resample_pcm16, send_audio, send_text, synthesize_piper, transcribe,
)


def test_round_trip_binary_audio():
    payload = bytes(range(256)) * 4
    frame = decode_frame(encode_frame(AUDIO_IN, 65537, payload))
    assert (frame.packet_type, frame.sequence, frame.payload) == (AUDIO_IN, 1, payload)


def test_empty_payload():
    encoded = encode_frame(4, 9, b"")
    assert len(encoded) == HEADER.size
    assert decode_frame(encoded).payload == b""


def test_rejects_bad_magic():
    with pytest.raises(ValueError, match="magic"):
        decode_frame(b"NO" + b"\\x00" * (HEADER.size - 2))


def test_rejects_truncated_frame():
    with pytest.raises(ValueError, match="truncated"):
        decode_frame(b"VA")


def test_rejects_length_mismatch():
    with pytest.raises(ValueError, match="mismatch"):
        decode_frame(encode_frame(1, 0, b"abc")[:-1])


def test_rejects_oversize_payload():
    with pytest.raises(ValueError, match="exceeds"):
        encode_frame(1, 0, b"x" * (MAX_PAYLOAD + 1))


def test_stream_decoder_handles_fragmented_and_concatenated_frames():
    first = encode_frame(AUDIO_IN, 7, b"\\x00\\xff")
    second = encode_frame(4, 8, "Привет".encode())
    decoder = StreamDecoder()
    assert decoder.feed(b"noise" + first[:3]) == []
    result = decoder.feed(first[3:] + second)
    assert [(f.packet_type, f.sequence, f.payload) for f in result] == [
        (AUDIO_IN, 7, b"\\x00\\xff"), (4, 8, "Привет".encode())
    ]
    assert decoder.discarded_bytes == 5


def test_stream_decoder_recovers_after_bad_length_header():
    decoder = StreamDecoder()
    bad = HEADER.pack(MAGIC, AUDIO_IN, 1, MAX_PAYLOAD + 1)
    good = encode_frame(AUDIO_IN, 2, b"ok")
    frames = decoder.feed(bad + good)
    assert len(frames) == 1
    assert frames[0].payload == b"ok"
    assert decoder.rejected_frames == 1


def test_pcm_to_wav_rejects_odd_byte_count():
    with pytest.raises(ValueError, match="even"):
        pcm_to_wav(b"\\x00", 16000)


def test_pcm_to_wav_writes_mono_16bit():
    import io
    import wave
    wav_bytes = pcm_to_wav(b"\\x00\\x00" * 160, 16000)
    with wave.open(io.BytesIO(wav_bytes), "rb") as wav:
        assert wav.getnchannels() == 1
        assert wav.getsampwidth() == 2
        assert wav.getframerate() == 16000
        assert wav.getnframes() == 160


class FakePort:
    def __init__(self):
        self.data = bytearray()
    def write(self, data):
        self.data.extend(data)
        return len(data)
    def flush(self):
        pass


def test_send_audio_chunks_and_wraps_sequence():
    port = FakePort()
    pcm = b"\\x01\\x02" * 3000
    next_seq = send_audio(port, 65535, pcm)
    frames = []
    offset = 0
    while offset < len(port.data):
        _, _, _, length = HEADER.unpack_from(port.data, offset)
        size = HEADER.size + length
        frames.append(decode_frame(bytes(port.data[offset:offset + size])))
        offset += size
    assert [f.sequence for f in frames] == [65535, 0]
    assert b"".join(f.payload for f in frames) == pcm
    assert next_seq == 1


def test_resample_pcm16_changes_frame_count_and_preserves_format():
    source = b"\\x00\\x00" * 22050
    result = resample_pcm16(source, 22050, 16000)
    assert len(result) == 16000 * 2
    assert len(result) % 2 == 0


def test_resample_pcm16_rejects_invalid_rate():
    with pytest.raises(ValueError, match="positive"):
        resample_pcm16(b"\\x00\\x00", 0, 16000)


def test_send_text_keeps_utf8_codepoints_inside_each_frame(monkeypatch):
    import host.assistant as assistant
    monkeypatch.setattr(assistant, "MAX_PAYLOAD", 5)
    port = FakePort()
    text = "AЖ🙂Б"
    next_seq = send_text(port, 41, text)
    frames = []
    offset = 0
    while offset < len(port.data):
        _, _, _, length = HEADER.unpack_from(port.data, offset)
        size = HEADER.size + length
        frames.append(decode_frame(bytes(port.data[offset:offset + size])))
        offset += size
    assert all(frame.packet_type == TEXT for frame in frames)
    assert all(len(frame.payload.decode("utf-8")) >= 1 for frame in frames)
    assert "".join(frame.payload.decode("utf-8") for frame in frames) == text
    assert [frame.sequence for frame in frames] == [41, 42, 43]
    assert next_seq == 44


class TimeoutPort:
    def __init__(self, chunks):
        self.chunks = iter(chunks)
        self.pending = bytearray()
    def read(self, count):
        if not self.pending:
            try:
                self.pending.extend(next(self.chunks))
            except StopIteration:
                return b""
            if not self.pending:
                return b""
        result = bytes(self.pending[:count])
        del self.pending[:count]
        return result


def test_read_exact_raises_on_serial_timeout():
    port = TimeoutPort([b"V", b"A", b""])
    with pytest.raises(TimeoutError, match="2 of 4 bytes"):
        read_exact(port, 4)


def test_read_frame_can_recover_after_partial_frame_timeout():
    valid = encode_frame(AUDIO_IN, 17, b"pcm")
    port = TimeoutPort([b"V", b"A", b"\\x02", b"", valid])
    with pytest.raises(TimeoutError):
        read_frame(port)
    assert read_frame(port) == (AUDIO_IN, 17, b"pcm")


def test_read_device_frame_returns_none_for_idle_open_port():
    port = TimeoutPort([b""])
    port.is_open = True
    assert read_device_frame(port) is None


def test_read_device_frame_raises_when_port_is_disconnected():
    port = TimeoutPort([b""])
    port.is_open = False
    with pytest.raises(ConnectionError, match="disconnected"):
        read_device_frame(port)


def test_recording_buffer_enforces_duration_limit_and_clears_on_overflow():
    buffer = bytearray(b"\\x00\\x00" * 3)
    cfg = {"sample_rate": 4, "max_recording_seconds": 1}
    append_recording_audio(buffer, b"\\x01\\x00" * 1, cfg)
    assert len(buffer) == 8
    with pytest.raises(RecordingTooLongError, match="1 seconds"):
        append_recording_audio(buffer, b"\\x02\\x00", cfg)
    assert buffer == b""


def test_recording_buffer_rejects_invalid_limit():
    with pytest.raises(ValueError, match="positive"):
        append_recording_audio(bytearray(), b"\\x00\\x00", {
            "sample_rate": 16000, "max_recording_seconds": 0
        })


def test_lm_studio_http_failure_is_propagated(monkeypatch):
    class Response:
        def raise_for_status(self):
            raise RuntimeError("HTTP 503")
    fake = types.SimpleNamespace(post=lambda *a, **k: Response())
    monkeypatch.setitem(sys.modules, "requests", fake)
    with pytest.raises(RuntimeError, match="503"):
        ask_lm_studio("hello", {
            "lm_studio_base_url": "http://localhost:1234/v1",
            "lm_studio_model": "test",
        })


def test_lm_studio_rejects_invalid_response(monkeypatch):
    class Response:
        def raise_for_status(self):
            pass
        def json(self):
            return {"choices": []}
    monkeypatch.setitem(sys.modules, "requests", types.SimpleNamespace(
        post=lambda *a, **k: Response()
    ))
    with pytest.raises(RuntimeError, match="invalid chat completion"):
        ask_lm_studio("hello", {
            "lm_studio_base_url": "http://localhost:1234/v1",
            "lm_studio_model": "test",
        })


def test_piper_process_failure_is_propagated(monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.CalledProcessError(1, args[0], stderr=b"model error")
    monkeypatch.setattr("host.assistant.subprocess.run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        synthesize_piper("hello", {
            "piper_executable": "piper", "piper_model": "voice.onnx",
            "sample_rate": 16000,
        })


def test_piper_missing_output_is_reported(monkeypatch):
    monkeypatch.setattr("host.assistant.subprocess.run", lambda *a, **k: None)
    with pytest.raises(RuntimeError, match="did not create"):
        synthesize_piper("hello", {
            "piper_executable": "piper", "piper_model": "voice.onnx",
            "sample_rate": 16000,
        })


def test_whisper_failure_propagates_to_pipeline_handler():
    class BrokenModel:
        def transcribe(self, *args, **kwargs):
            raise RuntimeError("Whisper unavailable")
    with pytest.raises(RuntimeError, match="Whisper unavailable"):
        transcribe(BrokenModel(), b"\\x00\\x00" * 10, {"sample_rate": 16000})
