#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "freertos/FreeRTOS.h"
typedef struct { uint32_t ts_ms; uint16_t len; uint8_t data[16]; char topic[32]; } poom_sbus_msg_t;
typedef void (*poom_sbus_handler_t)(const poom_sbus_msg_t *msg, void *user);
bool poom_sbus_subscribe_cb(const char *topic, poom_sbus_handler_t cb, void *user);
bool poom_sbus_unsubscribe_cb(const char *topic, poom_sbus_handler_t cb, void *user);
bool poom_sbus_publish(const char *topic, const void *data, size_t len, TickType_t to);
