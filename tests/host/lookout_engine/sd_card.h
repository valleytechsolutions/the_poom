/* Host stub for the LOOKOUT engine test: the "card" is a folder on the host. */
#pragma once
#include <stdbool.h>
#include "esp_err.h"
#ifndef LK_TEST_SD_ROOT
#define LK_TEST_SD_ROOT "lookout_sd"   /* relative to the current directory */
#endif
#define SD_CARD_PATH LK_TEST_SD_ROOT
esp_err_t sd_card_mount_lean(void);
esp_err_t sd_card_unmount(void);
bool sd_card_is_mounted(void);
esp_err_t sd_card_create_dir(const char *dir_name);
