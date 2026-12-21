"""Shared USB CDC framing helpers for the RP2350 voice assistant."""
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
