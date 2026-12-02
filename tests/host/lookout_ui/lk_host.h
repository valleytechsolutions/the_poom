/* Shared fake platform state for the LOOKOUT UI host test. */
#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
extern int64_t g_fake_us;
void vTaskDelay(uint32_t ticks);
#ifdef __cplusplus
}
#endif
