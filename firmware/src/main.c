/*
 * V2 touch bring-up firmware.
 *
 * This diagnostic target validates USB CDC + the V2 CST820 touch path.
 * It intentionally does not initialize the AMOLED or ES8311 yet: V1 panel
 * init code is not safe to reuse for the V2 CO5300AF-05 panel.
 */
#include <stdio.h>
#include "pico/stdlib.h"
#include "touch_cst820.h"

int main(void)
{
    stdio_init_all();
    sleep_ms(1200);
    printf("\nRP2350 Voice Assistant — V2 hardware probe\n");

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
