/* Host stub for the LOOKOUT engine test. */
#pragma once
#include <stdbool.h>
#include "esp_gap_ble_api.h"
typedef void (*poom_ble_scan_result_cb_t)(const esp_ble_gap_cb_param_t *scan_result);
void poom_ble_scan_register_cb(poom_ble_scan_result_cb_t callback);
void poom_ble_scan_set_filter_type(esp_ble_scan_filter_t filter_type);
void poom_ble_scan_set_scan_type(esp_ble_scan_type_t scan_type);
void poom_ble_scan_set_uart_forward_enabled(bool enabled);
esp_err_t poom_ble_scan_start(void);
esp_err_t poom_ble_scan_stop(void);
