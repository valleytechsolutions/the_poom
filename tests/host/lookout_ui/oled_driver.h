#pragma once
#include <stdint.h>
typedef struct { int width; int height; } oled_driver_t;
#define OLED_I2C_ADDRESS_DEFAULT 0x3C
#define OLED_CMD_DISPLAY_INVERT 0xA7
#define OLED_CMD_DISPLAY_NORMAL 0xA6
#define OLED_CMD_SET_CONTRAST 0x81
#define OLED_CMD_DISPLAY_ON 0xAF
#define OLED_CMD_DISPLAY_OFF 0xAE
static inline void oled_driver_init(oled_driver_t *d, int w, int h) { d->width = w; d->height = h; }
