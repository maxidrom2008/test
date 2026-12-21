#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint16_t x;
    uint16_t y;
    uint8_t gesture;
    bool pressed;
} cst820_point_t;

bool cst820_init(void);
bool cst820_read(cst820_point_t *point);
