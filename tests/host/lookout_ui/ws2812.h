#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
typedef struct { int led_count; uint8_t brightness; uint8_t px[16][3]; } ws2812_strip_t;
esp_err_t ws2812_init(ws2812_strip_t *s, int gpio_num, int led_count, bool is_rgbw, int resolution_hz);
void ws2812_deinit(ws2812_strip_t *s);
void ws2812_set_pixel(ws2812_strip_t *s, int idx, uint8_t r, uint8_t g, uint8_t b, uint8_t w);
void ws2812_clear(ws2812_strip_t *s);
void ws2812_set_brightness(ws2812_strip_t *s, uint8_t brightness);
esp_err_t ws2812_show(ws2812_strip_t *s);
