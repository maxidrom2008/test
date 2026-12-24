#include "co5300.h"
#include <stddef.h>
#include "board_v2.h"
#include "hardware/gpio.h"
#include "hardware/pio.h"
#include "pico/stdlib.h"
#include "qspi_tx.pio.h"

static PIO s_pio = pio0;
static uint s_sm;
static bool s_ready;

static inline void cs(bool active) { gpio_put(BOARD_LCD_CS, active ? 0 : 1); }
static inline void put_byte(uint8_t value) { pio_sm_put_blocking(s_pio, s_sm, (uint32_t)value << 24); }
static void drain_bus(void) {
    while (!pio_sm_is_tx_fifo_empty(s_pio, s_sm)) tight_loop_contents();
    busy_wait_us(2);
}
static void put_1wire_byte(uint8_t value) {
    for (int bit = 3; bit >= 0; --bit) {
        const uint8_t low = (value & (1u << (2 * bit))) ? 1u : 0u;
        const uint8_t high = (value & (1u << (2 * bit + 1))) ? 1u : 0u;
        put_byte((uint8_t)(low | (high << 4)));
    }
}
static void write_reg(uint8_t reg, const uint8_t *data, size_t length) {
    cs(true);
    put_1wire_byte(0x02); put_1wire_byte(0x00); put_1wire_byte(reg); put_1wire_byte(0x00);
    for (size_t i = 0; i < length; ++i) put_1wire_byte(data[i]);
    drain_bus(); cs(false);
}
static void write_cmd(uint8_t command) { write_reg(command, 0, 0); }
static bool write_u8(uint8_t reg, uint8_t value) { write_reg(reg, &value, 1); return true; }
static void panel_reset(void) {
    gpio_init(BOARD_LCD_RST); gpio_set_dir(BOARD_LCD_RST, GPIO_OUT);
    gpio_put(BOARD_LCD_RST, 1); sleep_ms(50);
    gpio_put(BOARD_LCD_RST, 0); sleep_ms(50);
    gpio_put(BOARD_LCD_RST, 1); sleep_ms(300);
}
static void set_full_window(void) {
    const uint16_t x_start = BOARD_LCD_X_OFFSET;
    const uint16_t x_end = BOARD_LCD_X_OFFSET + BOARD_LCD_WIDTH - 1;
    const uint8_t columns[4] = {(uint8_t)(x_start >> 8), (uint8_t)x_start,
                                 (uint8_t)(x_end >> 8), (uint8_t)x_end};
    const uint8_t rows[4] = {0x00, 0x00, (uint8_t)((BOARD_LCD_HEIGHT - 1) >> 8), (uint8_t)(BOARD_LCD_HEIGHT - 1)};
    write_reg(0x2A, columns, sizeof(columns)); write_reg(0x2B, rows, sizeof(rows));
}
static void begin_pixel_stream(void) {
    cs(true); put_1wire_byte(0x32); put_1wire_byte(0x00); put_1wire_byte(0x2C); put_1wire_byte(0x00); drain_bus();
}
static void put_pixel(uint16_t rgb565) { put_byte((uint8_t)(rgb565 >> 8)); put_byte((uint8_t)rgb565); }

bool co5300_init(void) {
    gpio_init(BOARD_LCD_CS); gpio_set_dir(BOARD_LCD_CS, GPIO_OUT); cs(false);
    const uint offset = pio_add_program(s_pio, &qspi_tx_program);
    s_sm = pio_claim_unused_sm(s_pio, true);
    qspi_tx_program_init(s_pio, s_sm, offset, BOARD_LCD_CLK, BOARD_LCD_D0, 2.0f);
    panel_reset();
    write_cmd(0x11); sleep_ms(120);
    write_u8(0xFE, 0x00); write_u8(0xC4, 0x80); write_u8(0x3A, 0x55);
    write_u8(0x53, 0x20); write_u8(0x63, 0xFF); write_cmd(0x29);
    write_u8(0x51, 0xD0); write_u8(0x58, 0x00); sleep_ms(20);
    s_ready = true; return true;
}

bool co5300_fill(uint16_t rgb565) {
    if (!s_ready) return false;
    set_full_window(); begin_pixel_stream();
    const uint32_t pixels = (uint32_t)BOARD_LCD_WIDTH * BOARD_LCD_HEIGHT;
    for (uint32_t i = 0; i < pixels; ++i) put_pixel(rgb565);
    drain_bus(); cs(false); return true;
}

bool co5300_test_pattern(void) {
    static const uint16_t bars[] = {0xF800,0x07E0,0x001F,0xFFFF,0xFFE0,0xF81F,0x07FF,0x4208};
    if (!s_ready) return false;
    set_full_window(); begin_pixel_stream();
    for (uint16_t y = 0; y < BOARD_LCD_HEIGHT; ++y) {
        for (uint16_t x = 0; x < BOARD_LCD_WIDTH; ++x) {
            const uint16_t color = (x >= BOARD_LCD_WIDTH - 8)
                ? 0xFFE0 : bars[((uint32_t)x * 8u) / BOARD_LCD_WIDTH];
            put_pixel(color);
        }
    }
    drain_bus(); cs(false); return true;
}
