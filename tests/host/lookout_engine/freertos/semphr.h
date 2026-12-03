/* Host stub for the LOOKOUT engine test: a mutex that can be made "busy". */
#pragma once
#include "freertos/FreeRTOS.h"
typedef struct lk_fake_mutex *SemaphoreHandle_t;
SemaphoreHandle_t xSemaphoreCreateMutex(void);
BaseType_t xSemaphoreTake(SemaphoreHandle_t s, TickType_t wait);
BaseType_t xSemaphoreGive(SemaphoreHandle_t s);
void vSemaphoreDelete(SemaphoreHandle_t s);
