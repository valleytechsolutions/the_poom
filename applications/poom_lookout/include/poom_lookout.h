// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM
//
// LOOKOUT recon engine: BLE + Wi-Fi listening, device table and fox-hunt
// RSSI tracking. It never connects, never pairs and never sends a Wi-Fi
// frame. BLE scanning is passive by default (no scan requests); the optional
// active mode sends scan requests to collect names from scan responses.
// Classification lives in poom_lookout_sig.h.

#ifndef POOM_LOOKOUT_H
#define POOM_LOOKOUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "poom_lookout_sig.h"

#ifdef __cplusplus
extern "C" {
#endif

#define LK_TR_BLE  (0U)
#define LK_TR_WIFI (1U)

#define LK_MAX_DEVICES   (192U)
#define LK_LIVE_MS       (15000U)   /* heard this recently = "live" */
#define LK_SD_DIR        "/lookout"
#define LK_SD_RULES_FILE "/lookout/targets.csv"
#define LK_SD_LOG_FILE   "/lookout/lookout_log.csv"

typedef enum
{
    LK_RADIOS_BOTH = 0,  /* alternate BLE and Wi-Fi windows */
    LK_RADIOS_BLE,
    LK_RADIOS_WIFI,
    LK_RADIOS_COUNT,
} lk_radios_t;

typedef struct
{
    uint32_t category_mask;  /* bit per lk_category_t */
    uint8_t min_confidence;  /* lk_confidence_t, LK_CONF_WEAK..LK_CONF_STRONG */
    uint8_t radios;          /* lk_radios_t */
    bool wifi_5ghz;          /* also hop common 5 GHz channels */
    bool ble_active;         /* active BLE scan (sends scan requests) */
    bool sd_log;             /* append new detections to the SD log */
} lk_config_t;

typedef struct
{
    uint8_t addr[6];
    uint8_t transport;      /* LK_TR_BLE / LK_TR_WIFI */
    uint8_t addr_type;      /* BLE HCI address type, 0 for Wi-Fi */
    uint8_t category;
    uint8_t confidence;
    uint8_t channel;        /* Wi-Fi channel it was heard on, 0 for BLE */
    int8_t rssi;            /* latest */
    int8_t best_rssi;
    bool remote_id;         /* name holds a decoded Remote ID basic ID */
    uint16_t hits;
    uint32_t first_ms;
    uint32_t last_ms;
    const char *evidence;
    char name[LK_NAME_LEN]; /* BLE name, SSID or Remote ID serial */
} lk_device_t;

typedef struct
{
    uint8_t category;
    uint8_t confidence;
    uint8_t transport;
    int8_t rssi;
    uint8_t addr[6];
    char name[LK_NAME_LEN];
} lk_event_t;

typedef enum
{
    LK_PHASE_IDLE = 0,
    LK_PHASE_STARTING,
    LK_PHASE_BLE,
    LK_PHASE_WIFI,
    LK_PHASE_SWITCHING,
} lk_phase_t;

typedef struct
{
    uint8_t phase;          /* lk_phase_t */
    uint8_t channel;        /* current Wi-Fi channel while in the Wi-Fi window */
    uint32_t ble_adverts;   /* advertisements heard this session */
    uint32_t wifi_frames;   /* frames heard this session */
    uint32_t dropped;       /* observations dropped by a full queue */
    uint16_t devices;       /* table occupancy (all categories) */
    uint16_t rules_loaded;  /* SD watch-list rules in use */
    int16_t rules_bad_line; /* first rejected line number, 0 if none */
    bool rules_file_found;
    bool log_active;
    bool log_failed;
    esp_err_t ble_error;    /* last BLE bring-up error, ESP_OK if none */
    esp_err_t wifi_error;   /* last Wi-Fi bring-up error, ESP_OK if none */
    uint32_t elapsed_ms;
} lk_stats_t;

typedef struct
{
    bool active;
    bool by_category;       /* follow the strongest device of a category */
    uint8_t transport;
    uint8_t category;
    uint8_t channel;
    uint8_t addr[6];        /* target, or the strongest member for a category hunt */
    int8_t rssi;            /* latest sample */
    bool have_sample;
    uint32_t age_ms;        /* since the latest sample */
    uint32_t samples;
} lk_hunt_status_t;

uint32_t lk_now_ms(void);

/** Start listening. Loads the SD watch list in the background. */
esp_err_t lk_engine_start(const lk_config_t *cfg);
/** Stop all radios and free every resource. Blocks up to 8 s. Returns
 *  ESP_OK once the engine is fully down (or was not running), or
 *  ESP_ERR_TIMEOUT when its task has not finished yet: the radios may still
 *  be on, and a later stop or start completes the cleanup. */
esp_err_t lk_engine_stop(void);
/** True from a successful start until a stop that returned ESP_OK. */
bool lk_engine_running(void);
void lk_engine_set_config(const lk_config_t *cfg);
void lk_engine_get_config(lk_config_t *out);
/** Forget every device of this session. */
void lk_engine_clear(void);

/** Per-category device counts for the current filter; live_mask marks
 *  categories with a device heard within LK_LIVE_MS. Returns false (and
 *  leaves the outputs untouched) when the table is momentarily busy. */
bool lk_engine_counts(uint16_t counts[LK_CAT_COUNT], uint32_t *live_mask, uint32_t *total);
/** Devices of one category (LK_CAT_NONE = all): live first, then priority,
 *  then best RSSI. Returns -1 when the table is momentarily busy. */
int lk_engine_devices(uint8_t category, lk_device_t *out, size_t cap);
/** One device by radio + address: 1 found, 0 not in the table (never seen
 *  or evicted), -1 when the engine is stopped or the table is busy. */
int lk_engine_device(uint8_t transport, const uint8_t addr[6], lk_device_t *out);
/** New detections for alerts, oldest first. */
bool lk_engine_pop_event(lk_event_t *out);
void lk_engine_stats(lk_stats_t *out);

/** Fox hunt: lock the radio onto one device, or onto a category. */
esp_err_t lk_engine_hunt_device(uint8_t transport, const uint8_t addr[6], uint8_t channel);
esp_err_t lk_engine_hunt_category(uint8_t category);
void lk_engine_hunt_stop(void);
void lk_engine_hunt_status(lk_hunt_status_t *out);

#ifdef __cplusplus
}
#endif

#endif /* POOM_LOOKOUT_H */
