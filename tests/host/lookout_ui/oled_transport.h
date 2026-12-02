#pragma once
#include <stdint.h>
#include "oled_driver.h"
static inline void oled_transport_display_image(oled_driver_t *d, int page, int col, const uint8_t *data, int len)
{ (void)d; (void)page; (void)col; (void)data; (void)len; }
static inline void oled_transport_send_commands(oled_driver_t *d, const uint8_t *cmds, unsigned len)
{ (void)d; (void)cmds; (void)len; }
