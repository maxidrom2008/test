/* RP2350 V2 display, touch and USB CDC transport bring-up. */
#include "pico/stdlib.h"
#include "hardware/gpio.h"
#include "board_v2.h"
#include "touch_cst820.h"
#include "co5300.h"
#include "usb_transport.h"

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
