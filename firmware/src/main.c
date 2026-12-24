/* RP2350 V2 display, touch and USB CDC transport bring-up. */
#include <stdio.h>
#include "pico/stdlib.h"
#include "hardware/gpio.h"
#include "board_v2.h"
#include "touch_cst820.h"
#include "co5300.h"
#include "usb_transport.h"
#include "hardware/i2c.h"

static bool es8311_probe(uint16_t *chip_id)
{
    uint8_t reg, low = 0, high = 0;
    if (chip_id == NULL) return false;
    reg = 0xFD;
    if (i2c_write_blocking(BOARD_I2C_PORT, BOARD_CODEC_ADDR, &reg, 1, true) != 1) return false;
    if (i2c_read_blocking(BOARD_I2C_PORT, BOARD_CODEC_ADDR, &low, 1, false) != 1) return false;
    reg = 0xFE;
    if (i2c_write_blocking(BOARD_I2C_PORT, BOARD_CODEC_ADDR, &reg, 1, true) != 1) return false;
    if (i2c_read_blocking(BOARD_I2C_PORT, BOARD_CODEC_ADDR, &high, 1, false) != 1) return false;
    *chip_id = (uint16_t)(((uint16_t)high << 8) | low);
    return true;
}

int main(void)
{
    stdio_init_all();
    va_usb_transport_init();

    gpio_init(BOARD_LCD_PWR_EN);
    gpio_set_dir(BOARD_LCD_PWR_EN, GPIO_OUT);
    gpio_put(BOARD_LCD_PWR_EN, 1);
    sleep_ms(1200);

    if (!co5300_init() || !co5300_test_pattern()) {
        (void)va_usb_send_status("CO5300 initialization/pattern failed");
        while (true) {
            va_usb_transport_task();
            tight_loop_contents();
        }
    }

    if (!cst820_init()) {
        (void)va_usb_send_status("CST820 not responding at I2C 0x15");
        while (true) {
            va_usb_transport_task();
            tight_loop_contents();
        }
    }

    uint16_t codec_id = 0;
    if (es8311_probe(&codec_id)) {
        char status[64];
        (void)snprintf(status, sizeof(status), "ES8311 detected, ID=0x%04X", codec_id);
        (void)va_usb_send_status(status);
    } else {
        (void)va_usb_send_status("ES8311 not responding at I2C 0x18");
    }
    (void)va_usb_send_status("RP2350 V2 USB transport ready");
    cst820_point_t point = {0};
    bool was_pressed = false;
    bool recording = false;

    while (true) {
        bool now_pressed;
        va_usb_transport_task();
        now_pressed = cst820_read(&point);

        if (now_pressed && !was_pressed) {
            recording = !recording;
            (void)va_usb_send_event(recording ? VA_EVENT_RECORD_START
                                              : VA_EVENT_RECORD_STOP);
            (void)va_usb_send_status(recording ? "Recording requested"
                                               : "Recording stopped");
        }

        was_pressed = now_pressed;
        sleep_ms(5);
    }
}
