#include "usb_transport.h"

#include <stdio.h>
#include <string.h>

#include "pico/stdlib.h"
#include "va_protocol.h"

#define VA_PACKET_EVENT    0x01u
#define VA_PACKET_AUDIO_IN 0x02u
#define VA_PACKET_AUDIO_OUT 0x03u
#define VA_PACKET_TEXT     0x04u
#define VA_PACKET_STATUS   0x05u

#define VA_AUDIO_RING_SIZE 32768u
#define VA_TEXT_SIZE       4096u
#define VA_STATUS_SIZE     256u

static va_parser_t s_parser;
static uint8_t s_audio_ring[VA_AUDIO_RING_SIZE];
static volatile size_t s_audio_read;
static volatile size_t s_audio_write;
static volatile size_t s_audio_used;
static uint32_t s_audio_dropped;
static uint16_t s_tx_sequence;
static char s_text[VA_TEXT_SIZE];
static size_t s_text_used;
static char s_status[VA_STATUS_SIZE];

static bool send_frame(uint8_t type, const uint8_t *payload, size_t length)
{
    uint8_t header[VA_HEADER_SIZE];
    size_t i;

    if (length > VA_MAX_PAYLOAD || (payload == NULL && length != 0u))
        return false;

    header[0] = VA_MAGIC_0;
    header[1] = VA_MAGIC_1;
    header[2] = type;
    header[3] = (uint8_t)(s_tx_sequence & 0xFFu);
    header[4] = (uint8_t)(s_tx_sequence >> 8);
    header[5] = (uint8_t)(length & 0xFFu);
    header[6] = (uint8_t)((length >> 8) & 0xFFu);
    header[7] = (uint8_t)((length >> 16) & 0xFFu);
    header[8] = (uint8_t)((length >> 24) & 0xFFu);

    for (i = 0; i < sizeof(header); ++i)
        putchar_raw(header[i]);
    for (i = 0; i < length; ++i)
        putchar_raw(payload[i]);
    stdio_flush();
    ++s_tx_sequence;
    return true;
}

static void append_audio(const uint8_t *data, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i) {
        if (s_audio_used == VA_AUDIO_RING_SIZE) {
            ++s_audio_dropped;
            continue;
        }
        s_audio_ring[s_audio_write] = data[i];
        s_audio_write = (s_audio_write + 1u) % VA_AUDIO_RING_SIZE;
        ++s_audio_used;
    }
}

static void append_text(const uint8_t *data, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i) {
        if (s_text_used + 1u >= sizeof(s_text)) {
            s_text_used = 0;
            s_text[0] = '\0';
        }
        s_text[s_text_used++] = (char)data[i];
    }
    s_text[s_text_used] = '\0';
}

static void on_frame(const va_frame_t *frame, void *context)
{
    (void)context;
    switch (frame->packet_type) {
    case VA_PACKET_AUDIO_OUT:
        /* PCM16 bytes are queued for the ES8311/DMA playback stage. */
        if ((frame->length & 1u) == 0u)
            append_audio(frame->payload, frame->length);
        break;
    case VA_PACKET_TEXT:
        append_text(frame->payload, frame->length);
        break;
    case VA_PACKET_STATUS: {
        size_t count = frame->length;
        if (count >= sizeof(s_status))
            count = sizeof(s_status) - 1u;
        memcpy(s_status, frame->payload, count);
        s_status[count] = '\0';
        break;
    }
    default:
        /* Unknown or device-originated packet types are ignored. */
        break;
    }
}

void va_usb_transport_init(void)
{
    va_parser_init(&s_parser);
    s_audio_read = 0;
    s_audio_write = 0;
    s_audio_used = 0;
    s_audio_dropped = 0;
    s_tx_sequence = 0;
    s_text_used = 0;
    s_text[0] = '\0';
    s_status[0] = '\0';
}

void va_usb_transport_task(void)
{
    int value;
    uint8_t byte;
    while ((value = getchar_timeout_us(0)) != PICO_ERROR_TIMEOUT) {
        byte = (uint8_t)value;
        (void)va_parser_feed(&s_parser, &byte, 1u, on_frame, NULL);
    }
}

bool va_usb_send_audio_in(const uint8_t *pcm16_le, size_t length)
{
    size_t offset = 0;
    if ((pcm16_le == NULL && length != 0u) || (length & 1u) != 0u)
        return false;
    while (offset < length) {
        size_t chunk = length - offset;
        if (chunk > VA_MAX_PAYLOAD)
            chunk = VA_MAX_PAYLOAD;
        if (!send_frame(VA_PACKET_AUDIO_IN, pcm16_le + offset, chunk))
            return false;
        offset += chunk;
    }
    return true;
}

bool va_usb_send_event(uint8_t event)
{
    return send_frame(VA_PACKET_EVENT, &event, 1u);
}

bool va_usb_send_status(const char *text)
{
    if (text == NULL)
        return false;
    return send_frame(VA_PACKET_STATUS, (const uint8_t *)text, strlen(text));
}

size_t va_usb_audio_read(uint8_t *destination, size_t capacity)
{
    size_t count = 0;
    if (destination == NULL)
        return 0;
    while (count < capacity && s_audio_used != 0u) {
        destination[count++] = s_audio_ring[s_audio_read];
        s_audio_read = (s_audio_read + 1u) % VA_AUDIO_RING_SIZE;
        --s_audio_used;
    }
    return count;
}

size_t va_usb_audio_available(void)
{
    return s_audio_used;
}

const char *va_usb_last_text(void)
{
    return s_text;
}

const char *va_usb_last_status(void)
{
    return s_status;
}

uint32_t va_usb_audio_dropped_bytes(void)
{
    return s_audio_dropped;
}
