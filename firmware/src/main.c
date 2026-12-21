/*
 * V2 touch bring-up firmware.
 *
 * This diagnostic target validates USB CDC + V2 CO5300/CST820 bring-up.
 * It initializes the V2 CO5300 panel, paints a solid test frame, and probes
 * CST820 touch. ES8311 audio and USB packet transport are not implemented yet.
 */
#include <stdio.h>
#include "pico/stdlib.h"
#include "hardware/gpio.h"
#include "board_v2.h"
#include "touch_cst820.h"
#include "co5300.h"

int main(void)
{
    stdio_init_all();

    // The RP2350 1.8-inch board routes the panel rail through this enable.
    // Keep it asserted during the V2 touch bring-up as well.
    gpio_init(BOARD_LCD_PWR_EN);
    gpio_set_dir(BOARD_LCD_PWR_EN, GPIO_OUT);
    gpio_put(BOARD_LCD_PWR_EN, 1);
    sleep_ms(1200);
    printf("\nRP2350 Voice Assistant — V2 hardware probe\n");

    if (!co5300_init()) {
        printf("ERROR: CO5300 initialization failed.\\n");
        while (true) tight_loop_contents();
    }
    co5300_fill(0x07E0); // solid green panel test
    printf("DISPLAY: CO5300 initialized; green test frame sent.\\n");

    if (!cst820_init()) {
        printf("ERROR: CST820 did not acknowledge at I2C 0x15. Check board revision, wiring, reset and I2C bus.\n");
        while (true) {
            tight_loop_contents();
        }
    }

    printf("READY: CST820 online. Touch the screen; coordinates will appear on USB CDC.\n");
    cst820_point_t p = {0};
    bool was_pressed = false;

    while (true) {
        const bool now_pressed = cst820_read(&p);
        if (now_pressed && !was_pressed) {
            printf("TOUCH:DOWN x=%u y=%u gesture=%u\n", p.x, p.y, p.gesture);
        } else if (now_pressed && was_pressed) {
            printf("TOUCH:MOVE x=%u y=%u\n", p.x, p.y);
        } else if (!now_pressed && was_pressed) {
            printf("TOUCH:UP\n");
        }
        was_pressed = now_pressed;
        sleep_ms(12);
    }
}
