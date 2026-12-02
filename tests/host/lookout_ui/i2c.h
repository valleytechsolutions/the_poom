#pragma once
#include "esp_err.h"
static inline esp_err_t i2c_init(void) { return ESP_OK; }
static inline esp_err_t i2c_register_device(unsigned char addr) { (void)addr; return ESP_OK; }
