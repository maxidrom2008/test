#include "va_protocol.h"

#include <string.h>

void va_parser_init(va_parser_t *parser)
{
    if (parser != NULL) {
        memset(parser, 0, sizeof(*parser));
    }
}

static void reset_frame(va_parser_t *parser)
{
    parser->header_used = 0;
    parser->payload_used = 0;
    parser->reading_payload = false;
    parser->frame.length = 0;
}

static void consume_header_byte(va_parser_t *parser, uint8_t byte)
{
    if (parser->header_used == 0) {
        if (byte == VA_MAGIC_0) {
            parser->header[parser->header_used++] = byte;
        } else {
            parser->discarded_bytes++;
        }
        return;
    }

    if (parser->header_used == 1 && byte != VA_MAGIC_1) {
        parser->discarded_bytes++;
        /* A second 'V' can be the beginning of the next magic sequence. */
        parser->header_used = (byte == VA_MAGIC_0) ? 1u : 0u;
        if (parser->header_used != 0) {
            parser->header[0] = byte;
        }
        return;
    }

    parser->header[parser->header_used++] = byte;
    if (parser->header_used == VA_HEADER_SIZE) {
        parser->frame.packet_type = parser->header[2];
        parser->frame.sequence = (uint16_t)parser->header[3] |
                                 ((uint16_t)parser->header[4] << 8);
        parser->frame.length = (uint32_t)parser->header[5] |
                               ((uint32_t)parser->header[6] << 8) |
                               ((uint32_t)parser->header[7] << 16) |
                               ((uint32_t)parser->header[8] << 24);
        if (parser->frame.length > VA_MAX_PAYLOAD) {
            parser->rejected_frames++;
            parser->discarded_bytes += VA_HEADER_SIZE;
            reset_frame(parser);
        } else {
            parser->reading_payload = true;
        }
    }
}

size_t va_parser_feed(va_parser_t *parser, const uint8_t *data, size_t length,
                      va_frame_callback_t callback, void *context)
{
    size_t completed = 0;
    size_t i;

    if (parser == NULL || (data == NULL && length != 0)) {
        return 0;
    }

    for (i = 0; i < length; ++i) {
        if (!parser->reading_payload) {
            consume_header_byte(parser, data[i]);
            if (parser->reading_payload && parser->frame.length == 0) {
                parser->completed_frames++;
                completed++;
                if (callback != NULL) {
                    callback(&parser->frame, context);
                }
                reset_frame(parser);
            }
            continue;
        }

        parser->frame.payload[parser->payload_used++] = data[i];
        if (parser->payload_used == parser->frame.length) {
            parser->completed_frames++;
            completed++;
            if (callback != NULL) {
                callback(&parser->frame, context);
            }
            reset_frame(parser);
        }
    }
    return completed;
}
