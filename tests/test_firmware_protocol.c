#include "va_protocol.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    unsigned count;
    uint8_t last_type;
    uint16_t last_sequence;
    uint32_t last_length;
    uint8_t payload[VA_MAX_PAYLOAD];
} capture_t;

static void capture_frame(const va_frame_t *frame, void *context)
{
    capture_t *capture = (capture_t *)context;
    capture->count++;
    capture->last_type = frame->packet_type;
    capture->last_sequence = frame->sequence;
    capture->last_length = frame->length;
    if (frame->length != 0) {
        memcpy(capture->payload, frame->payload, frame->length);
    }
}

static size_t make_frame(uint8_t *out, uint8_t type, uint16_t seq,
                         const uint8_t *payload, uint32_t length)
{
    out[0] = 'V'; out[1] = 'A'; out[2] = type;
    out[3] = (uint8_t)seq; out[4] = (uint8_t)(seq >> 8);
    out[5] = (uint8_t)length; out[6] = (uint8_t)(length >> 8);
    out[7] = (uint8_t)(length >> 16); out[8] = (uint8_t)(length >> 24);
    if (length) memcpy(out + VA_HEADER_SIZE, payload, length);
    return VA_HEADER_SIZE + length;
}

int main(void)
{
    va_parser_t parser;
    capture_t capture = {0};
    uint8_t bytes[VA_HEADER_SIZE + VA_MAX_PAYLOAD + 32];
    const uint8_t payload[] = {0x00, 0x7f, 0x80, 0xff, 'V', 'A'};
    size_t n;

    va_parser_init(&parser);
    n = make_frame(bytes, 0x03, 0x12ff, payload, sizeof(payload));
    assert(va_parser_feed(&parser, bytes, 3, capture_frame, &capture) == 0);
    assert(va_parser_feed(&parser, bytes + 3, n - 3, capture_frame, &capture) == 1);
    assert(capture.count == 1 && capture.last_type == 0x03);
    assert(capture.last_sequence == 0x12ff && capture.last_length == sizeof(payload));
    assert(memcmp(capture.payload, payload, sizeof(payload)) == 0);

    /* Noise, overlapping magic prefix, then two adjacent frames. */
    {
        const uint8_t noise[] = {'x', 'V', 'V'};
        assert(va_parser_feed(&parser, noise, sizeof(noise), capture_frame, &capture) == 0);
    }
    n = make_frame(bytes, 0x01, 7, NULL, 0);
    n += make_frame(bytes + n, 0x05, 8, payload, 2);
    assert(va_parser_feed(&parser, bytes, n, capture_frame, &capture) == 2);
    assert(capture.count == 3 && capture.last_type == 0x05);
    assert(capture.last_sequence == 8 && capture.last_length == 2);

    /* Oversized length is rejected and the next valid frame is still parsed. */
    bytes[0] = 'V'; bytes[1] = 'A'; bytes[2] = 0x02;
    bytes[3] = 0; bytes[4] = 0;
    bytes[5] = 1; bytes[6] = 16; bytes[7] = 0; bytes[8] = 0; /* 4097 */
    n = make_frame(bytes + VA_HEADER_SIZE, 0x04, 9, payload, 1);
    assert(va_parser_feed(&parser, bytes, VA_HEADER_SIZE + n, capture_frame, &capture) == 1);
    assert(parser.rejected_frames == 1 && capture.count == 4);
    assert(capture.last_sequence == 9 && capture.last_length == 1);

    /* Maximum legal payload is accepted. */
    memset(bytes + VA_HEADER_SIZE, 0x5a, VA_MAX_PAYLOAD);
    n = make_frame(bytes, 0x02, 10, bytes + VA_HEADER_SIZE, VA_MAX_PAYLOAD);
    assert(va_parser_feed(&parser, bytes, n, capture_frame, &capture) == 1);
    assert(capture.last_length == VA_MAX_PAYLOAD);
    puts("firmware protocol parser tests passed");
    return 0;
}
