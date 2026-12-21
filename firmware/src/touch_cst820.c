#include "touch_cst820.h"
#include <stddef.h>
#include <stdio.h>
#include "board_v2.h"

#include "hardware/gpio.h"
#include "hardware/i2c.h"
#include "pico/stdlib.h"

#define CST_REG_CHIP_ID 0xA7
#define CST_REG_DATA 0x01

static bool s_ready;

static bool read_regs(uint8_t reg, uint8_t *dst, size_t len)
{
    if (i2c_write_blocking(BOARD_I2C_PORT, BOARD_TOUCH_ADDR, &reg, 1, true) != 1)
        return false;
    return i2c_read_blocking(BOARD_I2C_PORT, BOARD_TOUCH_ADDR, dst, len, false) == (int)len;
}

bool cst820_init(void)
{
    i2c_init(BOARD_I2C_PORT, BOARD_I2C_HZ);
    gpio_set_function(BOARD_I2C_SDA, GPIO_FUNC_I2C);
    gpio_set_function(BOARD_I2C_SCL, GPIO_FUNC_I2C);
    gpio_pull_up(BOARD_I2C_SDA);
    gpio_pull_up(BOARD_I2C_SCL);

    gpio_init(BOARD_TOUCH_RST);
    gpio_set_dir(BOARD_TOUCH_RST, GPIO_OUT);
    gpio_put(BOARD_TOUCH_RST, 1);
    sleep_ms(20);
    gpio_put(BOARD_TOUCH_RST, 0);
    sleep_ms(20);
    gpio_put(BOARD_TOUCH_RST, 1);
    sleep_ms(120);

    gpio_init(BOARD_TOUCH_INT);
    gpio_set_dir(BOARD_TOUCH_INT, GPIO_IN);
    gpio_pull_up(BOARD_TOUCH_INT);

    // Probe the V2 CST820 address. Do not fall back to the V1 FT3168 address.
    uint8_t id = 0;
    s_ready = read_regs(CST_REG_CHIP_ID, &id, 1);
    if (!s_ready) return false;

    // Some CST820 lots expose a different ID value; ACK + readable register
    // is logged for diagnostics rather than hard-coding an unverified ID.
    printf("TOUCH:CST820 addr=0x%02X id=0x%02X\n", BOARD_TOUCH_ADDR, id);
    return true;
}

bool cst820_read(cst820_point_t *point)
{
    if (!s_ready || point == NULL) return false;

    // INT is active-low while a contact is present. Avoid unnecessary I2C
    // transactions when the controller is idle/asleep.
    if (gpio_get(BOARD_TOUCH_INT) != 0) {
        point->pressed = false;
        return false;
    }

    uint8_t data[6] = {0};
    if (!read_regs(CST_REG_DATA, data, sizeof(data))) return false;

    point->gesture = data[0];
    const uint8_t fingers = data[1] & 0x0F;
    if (fingers == 0) {
        point->pressed = false;
        return false;
    }

    point->x = (uint16_t)(((data[2] & 0x0F) << 8) | data[3]);
    point->y = (uint16_t)(((data[4] & 0x0F) << 8) | data[5]);
    point->pressed = true;
    return true;
}
