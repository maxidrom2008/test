#pragma once
#include <stdbool.h>
#include <stdint.h>
bool co5300_init(void);
bool co5300_fill(uint16_t rgb565);
bool co5300_test_pattern(void);
