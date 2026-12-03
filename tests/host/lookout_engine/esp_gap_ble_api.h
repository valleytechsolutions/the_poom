/* Host stub for the LOOKOUT engine test: the scan-result fields the engine reads. */
#pragma once
#include <stdint.h>
#include "esp_err.h"
typedef int esp_ble_scan_filter_t;
typedef int esp_ble_scan_type_t;
#define BLE_SCAN_TYPE_PASSIVE 0
#define BLE_SCAN_TYPE_ACTIVE 1
#define BLE_SCAN_FILTER_ALLOW_ALL 0
#define ESP_GAP_SEARCH_INQ_RES_EVT 0
#define ESP_GAP_SEARCH_INQ_CMPL_EVT 1
typedef struct
{
    struct
    {
        int search_evt;
        uint8_t bda[6];
        int ble_addr_type;
        int rssi;
        uint8_t ble_adv[62];
        uint8_t adv_data_len;
        uint8_t scan_rsp_len;
    } scan_rst;
} esp_ble_gap_cb_param_t;
