// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

#include "poom_ble_tracker.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_gap_ble_api.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "poom_ble_gatt_client.h"

#if POOM_BLE_TRACKER_ENABLE_LOG
    static const char *POOM_BLE_TRACKER_TAG = "poom_ble_tracker";

    #define POOM_BLE_TRACKER_PRINTF_E(fmt, ...) \
        printf("[E] [%s] %s:%d: " fmt "\n", POOM_BLE_TRACKER_TAG, __func__, __LINE__, ##__VA_ARGS__)

    #define POOM_BLE_TRACKER_PRINTF_I(fmt, ...) \
        printf("[I] [%s] %s:%d: " fmt "\n", POOM_BLE_TRACKER_TAG, __func__, __LINE__, ##__VA_ARGS__)

    #if POOM_BLE_TRACKER_DEBUG_LOG_ENABLED
        #define POOM_BLE_TRACKER_PRINTF_D(fmt, ...) \
            printf("[D] [%s] %s:%d: " fmt "\n", POOM_BLE_TRACKER_TAG, __func__, __LINE__, ##__VA_ARGS__)
    #else
        #define POOM_BLE_TRACKER_PRINTF_D(...) do { } while (0)
    #endif
#else
    #define POOM_BLE_TRACKER_PRINTF_E(...) do { } while (0)
    #define POOM_BLE_TRACKER_PRINTF_I(...) do { } while (0)
    #define POOM_BLE_TRACKER_PRINTF_D(...) do { } while (0)
#endif

/*
 * Scan timeout:
 * - Set to 0 to scan indefinitely (recommended for UI modules that need live updates).
 */
#define POOM_BLE_TRACKER_SCAN_DURATION_SECONDS (0)
#define POOM_BLE_TRACKER_RSSI_AT_1M_DBM (-65)
#define POOM_BLE_TRACKER_PATH_LOSS_EXPONENT (2.2f)
#define POOM_BLE_TRACKER_DISTANCE_SCALE (10.0f)

#ifndef POOM_BLE_TRACKER_RSSI_AVG_WINDOW
    #define POOM_BLE_TRACKER_RSSI_AVG_WINDOW (10U)
#endif

#ifndef POOM_BLE_TRACKER_RSSI_CACHE_SLOTS
    #define POOM_BLE_TRACKER_RSSI_CACHE_SLOTS (16U)
#endif

typedef struct {
    const char *name;
    const char *vendor;
} poom_ble_tracker_signature_t;

/* AD types / identifiers used to recognise trackers. */
#define POOM_BLE_TRACKER_AD_UUID16_INCOMPLETE (0x02U)
#define POOM_BLE_TRACKER_AD_UUID16_COMPLETE (0x03U)
#define POOM_BLE_TRACKER_AD_SERVICE_DATA16 (0x16U)
#define POOM_BLE_TRACKER_AD_MANUFACTURER (0xFFU)
#define POOM_BLE_TRACKER_APPLE_COMPANY_ID (0x004CU)
#define POOM_BLE_TRACKER_APPLE_FINDMY_TYPE (0x12U)
#define POOM_BLE_TRACKER_APPLE_FINDMY_LEN (0x19U)
#define POOM_BLE_TRACKER_TILE_UUID_A (0xFEEDU)
#define POOM_BLE_TRACKER_TILE_UUID_B (0xFEECU)

typedef struct {
    bool in_use;
    uint8_t mac_address[6];
    int8_t samples[POOM_BLE_TRACKER_RSSI_AVG_WINDOW];
    uint8_t count;
    uint8_t next_index;
    int32_t sum;
    TickType_t last_seen_tick;
} poom_ble_tracker_rssi_filter_t;

static TaskHandle_t s_scan_timer_task = NULL;
static poom_ble_tracker_scan_cb_t s_scan_callback = NULL;
static int s_scan_elapsed_seconds = 0;
static bool s_scanner_active = false;

static poom_ble_tracker_rssi_filter_t s_rssi_filters[POOM_BLE_TRACKER_RSSI_CACHE_SLOTS];

enum {
    POOM_BLE_TRACKER_SIG_AIRTAG = 0,
    POOM_BLE_TRACKER_SIG_UATAG,
    POOM_BLE_TRACKER_SIG_TILE,
};

static const poom_ble_tracker_signature_t s_tracker_signatures[] = {
    [POOM_BLE_TRACKER_SIG_AIRTAG] = {.name = "AirTag", .vendor = "Apple"},
    [POOM_BLE_TRACKER_SIG_UATAG] = {.name = "UATag", .vendor = "Apple"},
    [POOM_BLE_TRACKER_SIG_TILE] = {.name = "Tile", .vendor = "Tile"},
};

/**
 * @brief Internal helper for `poom_ble_tracker_rssi_filter_reset`.
 *
 * @return void
 */
static void poom_ble_tracker_rssi_filter_reset_(void) {
    memset(s_rssi_filters, 0, sizeof(s_rssi_filters));
}

/**
 * @brief Internal helper for `poom_ble_tracker_rssi_filter_get_slot`.
 *
 * @param[in] mac_address Parameter passed to the function.
 * @return poom_ble_tracker_rssi_filter_t *
 */
static poom_ble_tracker_rssi_filter_t *poom_ble_tracker_rssi_filter_get_slot_(const uint8_t mac_address[6]) {
    int first_free = -1;
    TickType_t oldest_tick = 0;
    int oldest_index = -1;

    if (mac_address == NULL) {
        return NULL;
    }

    for (size_t i = 0U; i < (sizeof(s_rssi_filters) / sizeof(s_rssi_filters[0])); i++) {
        if (s_rssi_filters[i].in_use) {
            if (memcmp(s_rssi_filters[i].mac_address, mac_address, 6U) == 0) {
                return &s_rssi_filters[i];
            }
            if ((oldest_index < 0) || (s_rssi_filters[i].last_seen_tick < oldest_tick)) {
                oldest_tick = s_rssi_filters[i].last_seen_tick;
                oldest_index = (int)i;
            }
        } else if (first_free < 0) {
            first_free = (int)i;
        }
    }

    int slot_index = (first_free >= 0) ? first_free : oldest_index;
    if (slot_index < 0) {
        return NULL;
    }

    poom_ble_tracker_rssi_filter_t *slot = &s_rssi_filters[slot_index];
    memset(slot, 0, sizeof(*slot));
    slot->in_use = true;
    memcpy(slot->mac_address, mac_address, 6U);
    slot->last_seen_tick = xTaskGetTickCount();
    return slot;
}

/**
 * @brief Internal helper for `poom_ble_tracker_rssi_filter_update_avg`.
 *
 * @param[in] mac_address Parameter passed to the function.
 * @param[in] rssi_dbm Parameter passed to the function.
 * @return float
 */
static float poom_ble_tracker_rssi_filter_update_avg_(const uint8_t mac_address[6], int rssi_dbm) {
    poom_ble_tracker_rssi_filter_t *slot = poom_ble_tracker_rssi_filter_get_slot_(mac_address);
    if (slot == NULL) {
        return (float)rssi_dbm;
    }

    slot->last_seen_tick = xTaskGetTickCount();

    if (slot->count < POOM_BLE_TRACKER_RSSI_AVG_WINDOW) {
        slot->samples[slot->next_index] = (int8_t)rssi_dbm;
        slot->sum += (int32_t)rssi_dbm;
        slot->count++;
        slot->next_index = (uint8_t)((slot->next_index + 1U) % POOM_BLE_TRACKER_RSSI_AVG_WINDOW);
    } else {
        const int old = (int)slot->samples[slot->next_index];
        slot->samples[slot->next_index] = (int8_t)rssi_dbm;
        slot->sum += (int32_t)rssi_dbm - (int32_t)old;
        slot->next_index = (uint8_t)((slot->next_index + 1U) % POOM_BLE_TRACKER_RSSI_AVG_WINDOW);
    }

    if (slot->count == 0U) {
        return (float)rssi_dbm;
    }

    return (float)slot->sum / (float)slot->count;
}

/**
 * @brief Estimate tracker distance from RSSI value.
 * @param[in/out] rssi_dbm Averaged RSSI in dBm.
 * @return esp_err_t
 */
static float poom_ble_tracker_estimate_distance_m_(float rssi_dbm) {
    float exponent = (POOM_BLE_TRACKER_RSSI_AT_1M_DBM - rssi_dbm) /
                     (10.0f * POOM_BLE_TRACKER_PATH_LOSS_EXPONENT);
    return powf(10.0f, exponent) / POOM_BLE_TRACKER_DISTANCE_SCALE;
}

/**
 * @brief Match advertisement data against known tracker signatures.
 *
 * Walks the AD structures (length, type, data) instead of comparing fixed
 * leading bytes:
 * - Apple Find My: manufacturer data, company 0x004C, type 0x12, length
 *   0x19. "AirTag" when it is the first AD structure (AirTag layout),
 *   "UATag" when it follows other structures (other Find My accessories).
 * - Tile: 16-bit service UUID 0xFEED/0xFEEC in a (in)complete 16-bit UUID
 *   list or in 16-bit service data.
 *
 * @param[in] adv_data Advertisement (+ scan response) payload.
 * @param[in] adv_len Payload length.
 * @param[out] out_signature Matched signature.
 * @return true when a tracker signature matched.
 */
static bool poom_ble_tracker_match_signature_(const uint8_t *adv_data,
                                              size_t adv_len,
                                              const poom_ble_tracker_signature_t **out_signature) {
    size_t offset = 0U;

    if ((adv_data == NULL) || (out_signature == NULL)) {
        return false;
    }

    while ((offset + 1U) < adv_len) {
        const size_t field_len = adv_data[offset];
        if (field_len == 0U) {
            break; /* early termination / padding */
        }

        const size_t end = offset + 1U + field_len;
        if (end > adv_len) {
            break; /* malformed: field runs past the payload */
        }

        const uint8_t type = adv_data[offset + 1U];
        const uint8_t *data = &adv_data[offset + 2U];
        const size_t data_len = field_len - 1U;

        if ((type == POOM_BLE_TRACKER_AD_MANUFACTURER) && (data_len >= 4U)) {
            const uint16_t company = (uint16_t)data[0] | ((uint16_t)data[1] << 8);
            if ((company == POOM_BLE_TRACKER_APPLE_COMPANY_ID) &&
                (data[2] == POOM_BLE_TRACKER_APPLE_FINDMY_TYPE) &&
                (data[3] == POOM_BLE_TRACKER_APPLE_FINDMY_LEN)) {
                *out_signature = (offset == 0U) ? &s_tracker_signatures[POOM_BLE_TRACKER_SIG_AIRTAG]
                                                : &s_tracker_signatures[POOM_BLE_TRACKER_SIG_UATAG];
                return true;
            }
        } else if ((type == POOM_BLE_TRACKER_AD_UUID16_INCOMPLETE) ||
                   (type == POOM_BLE_TRACKER_AD_UUID16_COMPLETE)) {
            for (size_t i = 0U; (i + 1U) < data_len; i += 2U) {
                const uint16_t uuid = (uint16_t)data[i] | ((uint16_t)data[i + 1U] << 8);
                if ((uuid == POOM_BLE_TRACKER_TILE_UUID_A) || (uuid == POOM_BLE_TRACKER_TILE_UUID_B)) {
                    *out_signature = &s_tracker_signatures[POOM_BLE_TRACKER_SIG_TILE];
                    return true;
                }
            }
        } else if ((type == POOM_BLE_TRACKER_AD_SERVICE_DATA16) && (data_len >= 2U)) {
            const uint16_t uuid = (uint16_t)data[0] | ((uint16_t)data[1] << 8);
            if ((uuid == POOM_BLE_TRACKER_TILE_UUID_A) || (uuid == POOM_BLE_TRACKER_TILE_UUID_B)) {
                *out_signature = &s_tracker_signatures[POOM_BLE_TRACKER_SIG_TILE];
                return true;
            }
        }

        offset = end;
    }

    return false;
}

/**
 * @brief Parse one scan result and fill tracker record when matched.
 * @param[in/out] scan_result Pointer to BLE scan result.
 * @param[in/out] tracker_record Pointer to tracker record output.
 * @return esp_err_t
 */
static void poom_ble_tracker_parse_adv_record_(const esp_ble_gap_cb_param_t *scan_result,
                                               poom_ble_tracker_profile_t *tracker_record) {
    const poom_ble_tracker_signature_t *signature = NULL;
    uint8_t copy_len;
    float rssi_avg;

    if ((scan_result == NULL) || (tracker_record == NULL)) {
        return;
    }

    size_t total_len = (size_t)scan_result->scan_rst.adv_data_len +
                       (size_t)scan_result->scan_rst.scan_rsp_len;
    if (total_len > sizeof(scan_result->scan_rst.ble_adv)) {
        total_len = sizeof(scan_result->scan_rst.ble_adv);
    }

    if (!poom_ble_tracker_match_signature_(scan_result->scan_rst.ble_adv,
                                           total_len,
                                           &signature)) {
        return;
    }

    tracker_record->is_tracker = true;
    tracker_record->name = signature->name;
    tracker_record->vendor = signature->vendor;
    tracker_record->rssi = scan_result->scan_rst.rssi;
    rssi_avg = poom_ble_tracker_rssi_filter_update_avg_(scan_result->scan_rst.bda, tracker_record->rssi);

    copy_len = scan_result->scan_rst.adv_data_len;
    if (copy_len > sizeof(tracker_record->adv_data)) {
        copy_len = sizeof(tracker_record->adv_data);
    }

    tracker_record->adv_data_length = copy_len;
    memcpy(tracker_record->mac_address, scan_result->scan_rst.bda, sizeof(tracker_record->mac_address));
    memcpy(tracker_record->adv_data, scan_result->scan_rst.ble_adv, copy_len);

    tracker_record->distance_m = poom_ble_tracker_estimate_distance_m_(rssi_avg);

    POOM_BLE_TRACKER_PRINTF_I("Tracker found: %s (%s), RSSI=%d dBm (avg=%.1f), distance=%.2f m",
                              tracker_record->name,
                              tracker_record->vendor,
                              tracker_record->rssi,
                              (double)rssi_avg,
                              tracker_record->distance_m);
}

/**
 * @brief Handle BLE GAP events and dispatch tracker records.
 * @param[in/out] event_type GAP event type.
 * @param[in/out] param GAP event payload.
 * @return esp_err_t
 */
static void poom_ble_tracker_handle_gap_event_(esp_gap_ble_cb_event_t event_type,
                                                esp_ble_gap_cb_param_t *param) {
    if (event_type != ESP_GAP_BLE_SCAN_RESULT_EVT) {
        return;
    }

    if ((param == NULL) || !s_scanner_active) {
        return;
    }

    if (param->scan_rst.search_evt != ESP_GAP_SEARCH_INQ_RES_EVT) {
        return;
    }

    if (param->scan_rst.adv_data_len == 0U) {
        return;
    }

    {
        poom_ble_tracker_profile_t tracker_record = {
            .rssi = 0,
            .name = "",
            .vendor = "",
            .mac_address = {0},
            .adv_data = {0},
            .adv_data_length = 0,
            .is_tracker = false,
            .distance_m = -1.0f,
        };

        poom_ble_tracker_parse_adv_record_(param, &tracker_record);

        const poom_ble_tracker_scan_cb_t cb = s_scan_callback;
        if (tracker_record.is_tracker && (cb != NULL)) {
            cb(tracker_record);
        }
    }
}

/**
 * @brief Run scan duration timer and stop scanner on timeout.
 * @param[in/out] arg Unused task argument.
 * @return esp_err_t
 */
#if (POOM_BLE_TRACKER_SCAN_DURATION_SECONDS > 0)

/**
 * @brief Runs the internal task for this module.
 *
 * @param[in] arg Parameter passed to the function.
 * @return void
 */
static void poom_ble_tracker_timer_task_(void *arg) {
    (void)arg;

    POOM_BLE_TRACKER_PRINTF_I("Scanner timer task started");
    s_scan_elapsed_seconds = 0;

    while (s_scanner_active) {
        vTaskDelay(pdMS_TO_TICKS(1000U));
        s_scan_elapsed_seconds++;

        if ((POOM_BLE_TRACKER_SCAN_DURATION_SECONDS > 0) &&
            (s_scan_elapsed_seconds >= POOM_BLE_TRACKER_SCAN_DURATION_SECONDS)) {
            POOM_BLE_TRACKER_PRINTF_I("Scan duration reached");
            poom_ble_tracker_stop();
            return;
        }
    }

    s_scan_timer_task = NULL;
    POOM_BLE_TRACKER_PRINTF_I("Scanner timer task stopped");
    vTaskDelete(NULL);
}
#endif /* POOM_BLE_TRACKER_SCAN_DURATION_SECONDS > 0 */

/**
 * @brief Register scan callback to receive tracker records.
 * @param[in/out] cb Callback function pointer.
 * @return esp_err_t
 */
void poom_ble_tracker_register_scan_callback(poom_ble_tracker_scan_cb_t cb) {
    s_scan_callback = cb;
}

/**
 * @brief Start BLE tracker scanning pipeline.
 * @return esp_err_t
 */
esp_err_t poom_ble_tracker_start(void) {
    poom_ble_gatt_client_scan_params_t scan_params;
    poom_ble_gatt_client_event_cb_t event_cb;
    esp_err_t err;

    if (s_scanner_active) {
        return ESP_OK;
    }

    poom_ble_tracker_rssi_filter_reset_();

    scan_params.remote_filter_service_uuid = poom_ble_gatt_client_default_service_uuid();
    scan_params.remote_filter_char_uuid = poom_ble_gatt_client_default_char_uuid();
    scan_params.notify_descr_uuid = poom_ble_gatt_client_default_notify_descr_uuid();
    scan_params.ble_scan_params = poom_ble_gatt_client_default_scan_params();

    poom_ble_gatt_client_set_scan_params(&scan_params);

    event_cb.handler_client_cb = NULL;
    event_cb.handler_gap_cb = poom_ble_tracker_handle_gap_event_;
    poom_ble_gatt_client_set_callbacks(event_cb);

    err = poom_ble_gatt_client_start();
    if (err != ESP_OK) {
        POOM_BLE_TRACKER_PRINTF_E("BLE client start failed: %s", esp_err_to_name(err));
        return err;
    }

    s_scanner_active = true;
    s_scan_elapsed_seconds = 0;

#if (POOM_BLE_TRACKER_SCAN_DURATION_SECONDS > 0)
    if (s_scan_timer_task == NULL) {
        if (xTaskCreate(poom_ble_tracker_timer_task_,
                        "poom_ble_tracker_task",
                        4096,
                        NULL,
                        5,
                        &s_scan_timer_task) != pdPASS) {
            s_scanner_active = false;
            poom_ble_gatt_client_stop();
            POOM_BLE_TRACKER_PRINTF_E("Failed to create scanner timer task");
            return ESP_FAIL;
        }
    }
#endif /* POOM_BLE_TRACKER_SCAN_DURATION_SECONDS > 0 */

    POOM_BLE_TRACKER_PRINTF_I("Scanner started");
    return ESP_OK;
}

/**
 * @brief Stop BLE tracker scanning pipeline.
 * @return esp_err_t
 */
void poom_ble_tracker_stop(void) {
    TaskHandle_t current_task;

    s_scanner_active = false;
    s_scan_elapsed_seconds = 0;

    poom_ble_gatt_client_stop();
    poom_ble_tracker_rssi_filter_reset_();

    if (s_scan_timer_task != NULL) {
        current_task = xTaskGetCurrentTaskHandle();
        if (current_task == s_scan_timer_task) {
            s_scan_timer_task = NULL;
            POOM_BLE_TRACKER_PRINTF_I("Scanner stopped from timer task");
            vTaskDelete(NULL);
            return;
        }

        vTaskDelete(s_scan_timer_task);
        s_scan_timer_task = NULL;
    }

    POOM_BLE_TRACKER_PRINTF_I("Scanner stopped");
}

/**
 * @brief Check if BLE tracker scanner is active.
 * @return esp_err_t
 */
bool poom_ble_tracker_is_active(void) {
    return s_scanner_active;
}

/**
 * @brief Append one tracker profile to a dynamic list.
 * @param[in/out] profiles Pointer to dynamic profile array pointer.
 * @param[in/out] num_profiles Pointer to current profile count.
 * @param[in/out] new_profile Profile to append.
 * @return esp_err_t
 */
void poom_ble_tracker_add_profile(poom_ble_tracker_profile_t **profiles,
                                  uint16_t *num_profiles,
                                  poom_ble_tracker_profile_t new_profile) {
    poom_ble_tracker_profile_t *new_profiles;

    if ((profiles == NULL) || (num_profiles == NULL)) {
        return;
    }

    new_profiles = realloc(*profiles, (size_t)(*num_profiles + 1U) * sizeof(poom_ble_tracker_profile_t));
    if (new_profiles == NULL) {
        return;
    }

    *profiles = new_profiles;
    (*profiles)[*num_profiles] = new_profile;
    (*num_profiles)++;
}

/**
 * @brief Find tracker profile index by MAC address.
 * @param[in/out] profiles Pointer to profile array.
 * @param[in/out] num_profiles Number of profiles in the array.
 * @param[in/out] mac_address Pointer to 6-byte MAC address.
 * @return esp_err_t
 */
int poom_ble_tracker_find_profile_by_mac(const poom_ble_tracker_profile_t *profiles,
                                         uint16_t num_profiles,
                                         const uint8_t mac_address[6]) {
    uint16_t i;

    if ((profiles == NULL) || (mac_address == NULL)) {
        return -1;
    }

    for (i = 0U; i < num_profiles; i++) {
        if (memcmp(profiles[i].mac_address, mac_address, 6U) == 0) {
            return (int)i;
        }
    }

    return -1;
}
