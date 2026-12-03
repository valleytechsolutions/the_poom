#pragma once
#include "lk_host.h"
static inline int64_t esp_timer_get_time(void) { return g_fake_us; }
