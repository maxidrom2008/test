"""USB CDC framing helpers shared by the RP2350 firmware and Windows host."""
from __future__ import annotations

import struct
from dataclasses import dataclass

MAGIC = b"VA"
HEADER = struct.Struct("<2sBHI")
MAX_PAYLOAD = 4096

EVENT = 0x01
AUDIO_IN = 0x02
AUDIO_OUT = 0x03
TEXT = 0x04
STATUS = 0x05


@dataclass(frozen=True)
class Frame:
    packet_type: int
    sequence: int
    payload: bytes


def encode_frame(packet_type: int, sequence: int, payload: bytes) -> bytes:
    if len(payload) > MAX_PAYLOAD:
        raise ValueError(f"payload exceeds {MAX_PAYLOAD} bytes")
    return HEADER.pack(MAGIC, packet_type, sequence & 0xFFFF, len(payload)) + payload


def decode_frame(data: bytes) -> Frame:
    if len(data) < HEADER.size:
        raise ValueError("truncated frame header")
    magic, packet_type, sequence, length = HEADER.unpack_from(data)
    if magic != MAGIC:
        raise ValueError("invalid frame magic")
    if length > MAX_PAYLOAD:
        raise ValueError("oversized payload")
    if len(data) != HEADER.size + length:
        raise ValueError("frame length mismatch")
    return Frame(packet_type, sequence, data[HEADER.size:])


class StreamDecoder:
    """Incremental decoder; tolerates arbitrary USB read boundaries and junk bytes."""

    def __init__(self) -> None:
        self._buffer = bytearray()
        self.discarded_bytes = 0
        self.rejected_frames = 0

    def feed(self, data: bytes) -> list[Frame]:
        self._buffer.extend(data)
        frames: list[Frame] = []
        while True:
            start = self._buffer.find(MAGIC)
            if start < 0:
                # Keep a trailing first magic byte in case the next read completes it.
                keep = 1 if self._buffer.endswith(MAGIC[:1]) else 0
                discard = len(self._buffer) - keep
                if discard:
                    del self._buffer[:discard]
                    self.discarded_bytes += discard
                break
            if start:
                del self._buffer[:start]
                self.discarded_bytes += start
            if len(self._buffer) < HEADER.size:
                break
            _, packet_type, sequence, length = HEADER.unpack_from(self._buffer)
            if length > MAX_PAYLOAD:
                del self._buffer[0]
                self.rejected_frames += 1
                self.discarded_bytes += 1
                continue
            total = HEADER.size + length
            if len(self._buffer) < total:
                break
            payload = bytes(self._buffer[HEADER.size:total])
            del self._buffer[:total]
            frames.append(Frame(packet_type, sequence, payload))
        return frames
