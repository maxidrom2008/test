#pragma once
#include "hardware/i2c.h"

/*
 * RP2350-Touch-AMOLED-1.8 board wiring reference.
 *
 * The GPIO mapping below is taken from a public hardware-tested RP2350 1.8
 * board implementation and must still be checked against the exact V2
 * Waveshare demo/schematic before enabling panel/audio output. The V2 wiki
 * table supplied by the owner confirms CO5300AF-05 + CST820, not the V1
 * SH8601 + FT3168 combination.
 */
#define BOARD_I2C_SDA       6
#define BOARD_I2C_SCL       7
#define BOARD_I2C_PORT      i2c1
#define BOARD_I2C_HZ        400000

#define BOARD_TOUCH_ADDR    0x15
#define BOARD_TOUCH_RST     5
#define BOARD_TOUCH_INT     4

#define BOARD_LCD_CS        9
#define BOARD_LCD_CLK       10
#define BOARD_LCD_D0        11
#define BOARD_LCD_D1        12
#define BOARD_LCD_D2        13
#define BOARD_LCD_D3        14
#define BOARD_LCD_RST       15
#define BOARD_LCD_TE        16
#define BOARD_LCD_PWR_EN    17

#define BOARD_LCD_X_OFFSET  16  /* V2 CO5300 example uses 16-column GRAM gap */
#define BOARD_LCD_WIDTH     368
#define BOARD_LCD_HEIGHT    448

/* Provisional RP2350 audio net map; V2 audio revision still requires confirmation. */
#define BOARD_CODEC_ADDR    0x18
#define BOARD_AUDIO_PA_EN   19
#define BOARD_AUDIO_DOUT    20
#define BOARD_AUDIO_DIN     21
#define BOARD_AUDIO_MCLK    22
#define BOARD_AUDIO_LRCLK   23
#define BOARD_AUDIO_BCLK    24
