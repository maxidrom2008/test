/* V2 display/touch diagnostic firmware. */
#include <stdio.h>
#include "pico/stdlib.h"
#include "hardware/gpio.h"
#include "board_v2.h"
#include "touch_cst820.h"
#include "co5300.h"

static const uint16_t touch_colors[] = {0xF800, 0x001F, 0xFFFF, 0x0000, 0x07E0};

int main(void)
{
    stdio_init_all();
    gpio_init(BOARD_LCD_PWR_EN);
    gpio_set_dir(BOARD_LCD_PWR_EN, GPIO_OUT);
    gpio_put(BOARD_LCD_PWR_EN, 1);
    sleep_ms(1200);
    printf("\nRP2350 Voice Assistant — V2 display/touch probe\n");

    if (!co5300_init() || !co5300_test_pattern()) {
        printf("ERROR: CO5300 initialization/pattern failed.\n");
        while (true) tight_loop_contents();
    }
    printf("DISPLAY: 8 color bars; final 8 columns are yellow edge marker.\n");

    if (!cst820_init()) {
        printf("ERROR: CST820 did not acknowledge at I2C 0x%02X.\n", BOARD_TOUCH_ADDR);
        while (true) tight_loop_contents();
    }
    printf("READY: touch cycles red/blue/white/black/green; coordinates on USB CDC.\n");

    cst820_point_t p = {0};
    bool was_pressed = false;
    size_t color_index = 0;
    while (true) {
        const bool now_pressed = cst820_read(&p);
        if (now_pressed && !was_pressed) {
            const uint16_t color = touch_colors[color_index];
            if (co5300_fill(color))
                printf("TOUCH:DOWN x=%u y=%u gesture=%u color=%u\n", p.x, p.y, p.gesture, (unsigned)color);
            else
                printf("DISPLAY: fill failed\n");
            color_index = (color_index + 1) % (sizeof(touch_colors) / sizeof(touch_colors[0]));
        } else if (now_pressed && was_pressed) {
            printf("TOUCH:MOVE x=%u y=%u\n", p.x, p.y);
        } else if (!now_pressed && was_pressed) {
            printf("TOUCH:UP\n");
        }
        was_pressed = now_pressed;
        sleep_ms(20);
    }
}
