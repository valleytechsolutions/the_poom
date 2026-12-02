#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
esp_err_t poom_ble_gatt_client_stop(void);
void poom_ble_gatt_client_set_remote_bda(const uint8_t bda[6]);
void poom_ble_gatt_client_set_remote_device_name(const char *name);
void poom_ble_gatt_client_set_recon_mode(bool enable);
void poom_ble_gatt_client_set_bonding(bool enable);
