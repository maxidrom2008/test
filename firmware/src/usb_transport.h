#ifndef VA_USB_TRANSPORT_H
#define VA_USB_TRANSPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VA_EVENT_RECORD_START 1u
#define VA_EVENT_RECORD_STOP  2u

void va_usb_transport_init(void);
void va_usb_transport_task(void);
bool va_usb_send_event(uint8_t event);
bool va_usb_send_audio_in(const uint8_t *pcm16_le, size_t length);
bool va_usb_send_status(const char *text);
size_t va_usb_audio_read(uint8_t *destination, size_t capacity);
size_t va_usb_audio_available(void);
const char *va_usb_last_text(void);
const char *va_usb_last_status(void);
uint32_t va_usb_audio_dropped_bytes(void);

#endif
