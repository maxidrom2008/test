#ifndef VA_PROTOCOL_H
#define VA_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VA_MAGIC_0 ((uint8_t)'V')
#define VA_MAGIC_1 ((uint8_t)'A')
#define VA_HEADER_SIZE 9u
#define VA_MAX_PAYLOAD 4096u

typedef struct {
    uint8_t packet_type;
    uint16_t sequence;
    uint32_t length;
    uint8_t payload[VA_MAX_PAYLOAD];
} va_frame_t;

typedef void (*va_frame_callback_t)(const va_frame_t *frame, void *context);

typedef struct {
    va_frame_t frame;
    uint8_t header[VA_HEADER_SIZE];
    uint8_t header_used;
    uint32_t payload_used;
    bool reading_payload;
    uint32_t discarded_bytes;
    uint32_t rejected_frames;
    uint32_t completed_frames;
} va_parser_t;

void va_parser_init(va_parser_t *parser);
size_t va_parser_feed(va_parser_t *parser, const uint8_t *data, size_t length,
                      va_frame_callback_t callback, void *context);

#endif
