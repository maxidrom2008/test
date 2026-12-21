# USB CDC packet protocol (initial proposal)

Transport: USB CDC serial, 115200 baud setting is conventional for COM APIs but USB CDC throughput is USB-controlled. Binary packet framing is independent of baud.

All multi-byte integers are little-endian.

## Frame

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 2 | Magic bytes: ASCII `VA` |
| 2 | 1 | Packet type |
| 3 | 2 | Sequence number (uint16) |
| 5 | 4 | Payload length (uint32) |
| 9 | N | Payload |

Maximum payload: 4096 bytes. No checksum in v0; add CRC and resynchronization hardening before long-running release use.

## Packet types

| Type | Direction | Payload |
|---:|---|---|
| 0x01 | Device → PC | EVENT: one byte (1=recording started, 2=recording stopped, 3=button/touch event) |
| 0x02 | Device → PC | AUDIO_IN: raw signed PCM16 little-endian, mono, 16 kHz |
| 0x03 | PC → Device | AUDIO_OUT: raw signed PCM16 little-endian, mono, 16 kHz |
| 0x04 | PC → Device | TEXT: UTF-8 response text |
| 0x05 | PC → Device | STATUS: UTF-8 status string |
| 0x06 | Device → PC | TEXT: UTF-8 recognized/display text (optional) |

## Conversation

1. Device sends EVENT(1) when user starts capture.
2. Device sends AUDIO_IN frames while capturing.
3. Device sends EVENT(2) at end of capture.
4. PC transcribes accumulated PCM, calls the configured LLM and synthesizes speech.
5. PC sends TEXT and AUDIO_OUT chunks.
6. Device plays audio and returns to idle.

Chunk boundaries do not imply audio phrase boundaries. Device must use backpressure/ring buffers for playback. The initial Python client has a simple synchronous implementation; production firmware should add flow control, timeouts, sequence validation, CRC and reconnect handling.

## Important

This is a proposed host/firmware contract for this repository, not a Waveshare-defined protocol. Both ends must implement the same framing before the system works.
