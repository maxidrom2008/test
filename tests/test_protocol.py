import pytest

from host.protocol import (
    AUDIO_IN, HEADER, MAGIC, MAX_PAYLOAD,
    decode_frame, encode_frame,
)


def test_round_trip_binary_audio():
    payload = bytes(range(256)) * 4
    encoded = encode_frame(AUDIO_IN, 65537, payload)
    frame = decode_frame(encoded)
    assert frame.packet_type == AUDIO_IN
    assert frame.sequence == 1
    assert frame.payload == payload


def test_empty_payload():
    encoded = encode_frame(4, 9, b"")
    assert len(encoded) == HEADER.size
    assert decode_frame(encoded).payload == b""


def test_rejects_bad_magic():
    with pytest.raises(ValueError, match="magic"):
        decode_frame(b"NO" + b"\x00" * (HEADER.size - 2))


def test_rejects_truncated_frame():
    with pytest.raises(ValueError, match="truncated"):
        decode_frame(b"VA")


def test_rejects_length_mismatch():
    with pytest.raises(ValueError, match="mismatch"):
        decode_frame(encode_frame(1, 0, b"abc")[:-1])


def test_rejects_oversize_payload():
    with pytest.raises(ValueError, match="exceeds"):
        encode_frame(1, 0, b"x" * (MAX_PAYLOAD + 1))
