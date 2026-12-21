#include "touch_cst820.h"
#include <stddef.h>
#include <stdio.h>
#include "board_v2.h"
#include "hardware/gpio.h"
#include "hardware/i2c.h"
#include "pico/stdlib.h"

#define CST_REG_GESTURE_ID       0x01
#define CST_REG_FINGER_NUMBER    0x02
#define CST_REG_XPOS_HIGH        0x03
#define CST_REG_XPOS_LOW         0x04
#define CST_REG_YPOS_HIGH        0x05
#define CST_REG_YPOS_LOW         0x06
#define CST_REG_CHIP_ID          0xA7
#define CST_REG_INTERRUPT_MODE   0xFA
#define CST_INTERRUPT_GESTURE    0x10

static bool s_ready;

static bool read_regs(uint8_t reg, uint8_t *dst, size_t len)
{
    if (i2c_write_blocking(BOARD_I2C_PORT, BOARD_TOUCH_ADDR, &reg, 1, true) != 1)
        return false;
    return i2c_read_blocking(BOARD_I2C_PORT, BOARD_TOUCH_ADDR, dst, len, false) == (int)len;
}

static bool write_reg(uint8_t reg, uint8_t value)
{
    const uint8_t data[2] = {reg, value};
    return i2c_write_blocking(BOARD_I2C_PORT, BOARD_TOUCH_ADDR, data, 2, false) == 2;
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
    sleep_ms(100);
    gpio_put(BOARD_TOUCH_RST, 0);
    sleep_ms(10);
    gpio_put(BOARD_TOUCH_RST, 1);
    sleep_ms(200);

    gpio_init(BOARD_TOUCH_INT);
    gpio_set_dir(BOARD_TOUCH_INT, GPIO_IN);
    gpio_pull_up(BOARD_TOUCH_INT);

    uint8_t id = 0;
    s_ready = read_regs(CST_REG_CHIP_ID, &id, 1);
    if (!s_ready) {
        printf("TOUCH: no ACK at I2C 0x%02X\n", BOARD_TOUCH_ADDR);
        return false;
    }

    // Waveshare V2 examples use this CST816x-compatible register contract
    // for the fitted CST820 and configure gesture-pulse interrupts.
    if (!write_reg(CST_REG_INTERRUPT_MODE, CST_INTERRUPT_GESTURE)) {
        s_ready = false;
        printf("TOUCH: failed to configure interrupt mode\n");
        return false;
    }

    printf("TOUCH:CST820 addr=0x%02X id=0x%02X\n", BOARD_TOUCH_ADDR, id);
    return true;
}

bool cst820_read(cst820_point_t *point)
{
    if (!s_ready || point == NULL) return false;

    // INT is configured as a gesture pulse, not a held contact signal.
    // Poll the coordinate registers so press/release state is not missed.
    uint8_t data[6] = {0};
    if (!read_regs(CST_REG_GESTURE_ID, data, sizeof(data))) {
        point->pressed = false;
        return false;
    }

    point->gesture = data[0];
    if ((data[1] & 0x0F) == 0) {
        point->pressed = false;
        return false;
    }

    const uint16_t x = (uint16_t)(((data[2] & 0x0F) << 8) | data[3]);
    const uint16_t y = (uint16_t)(((data[4] & 0x0F) << 8) | data[5]);
    if (x >= BOARD_LCD_WIDTH || y >= BOARD_LCD_HEIGHT) {
        point->pressed = false;
        return false;
    }

    point->x = x;
    point->y = y;
    point->pressed = true;
    return true;
}
