// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM
//
// LOOKOUT recon engine.
//
// Radio model: the ESP32-C5 shares one 2.4 GHz front end between Wi-Fi and
// BLE, so LOOKOUT time-slices them the same way POOM's Drone ID scanner does:
// a BLE window (passive-friendly continuous scan) alternates with a Wi-Fi
// promiscuous window that hops channels. Each radio is fully brought down
// before the other starts. A fox hunt locks the radio onto the target.
//
// Threading: the BLE (BTC task) and Wi-Fi (wifi task) receive callbacks only
// classify with the bounded parser and enqueue matches; they never block,
// allocate, log or touch the SD card. The engine task owns the device table,
// the SD watch list and the SD log.

#include "poom_lookout.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "esp_gap_ble_api.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "poom_ble_gatt_client.h"
#include "poom_ble_scan.h"
#include "poom_wifi_ctrl.h"
#include "sd_card.h"

static const char *TAG = "lookout";

#define LK_QUEUE_DEPTH      (48U)
#define LK_EVENT_RING       (16U)
#define LK_BLE_WINDOW_MS    (6000U)
#define LK_WIFI_WINDOW_MS   (6000U)
#define LK_HOP_MS           (220U)
#define LK_RETRY_MS         (3000U)
#define LK_HUNT_SWEEP_MS    (12000U)  /* stale Wi-Fi hunt: sweep channels again */
#define LK_HUNT_SWITCH_DB   (4)       /* category hunt: a new member must be this much louder */
#define LK_DEDUPE_MS        (300U)
#define LK_TASK_STACK       (5120U)
#define LK_TASK_PRIO        (5U)
#define LK_STOP_WAIT_MS     (8000U)
#define LK_RULES_FILE_MAX   (16384U)
#define LK_SEEN_CACHE       (16U)
#define LK_DRAIN_MAX        (32U)     /* observations per pass, so hopping never stalls */
#define LK_LOG_SYNC_MS      (1000U)   /* commit logged rows to the card at most this late */
#define LK_HUNT_REBUILD_MS  (2000U)   /* type hunt: refresh the members' channel list */
#define LK_HUNT_DISCOVER    (4U)      /* type hunt: every 4th hop visits the full list */

/* 1/6/11 are revisited often: most infrastructure sits there. */
static const uint8_t s_channels_24[] = {
    1, 6, 11, 2, 3, 1, 6, 11, 4, 5, 1, 6, 11, 7, 8, 1, 6, 11, 9, 10, 1, 6, 11, 12, 13,
};
#if defined(CONFIG_IDF_TARGET_ESP32C5)
static const uint8_t s_channels_dual[] = {
    1, 6, 11, 2, 3, 36, 40, 1, 6, 11, 4, 5, 44, 48, 1, 6, 11, 7, 8, 149, 153,
    1, 6, 11, 9, 10, 157, 161, 165, 1, 6, 11, 12, 13,
};
#endif

typedef struct
{
    uint8_t addr[6];
    uint8_t transport;
    uint8_t addr_type;
    uint8_t category;
    uint8_t confidence;
    uint8_t channel;
    int8_t rssi;
    bool remote_id;         /* name is a decoded Remote ID basic ID */
    const char *evidence;
    char name[LK_NAME_LEN];
} lk_obs_t;

typedef struct
{
    uint8_t addr[6];
    uint8_t category;
    uint8_t confidence;
    uint32_t ms;
} lk_seen_t;

typedef struct
{
    /* Owned by the engine task; guarded by `lock` for readers. */
    lk_device_t *devices;
    size_t device_count;
    lk_event_t events[LK_EVENT_RING];
    uint8_t event_head;
    uint8_t event_count;
    lk_rule_t *rules;
    size_t rule_count;
    FILE *log;
    bool sd_mounted_by_us;
    bool log_dirty;          /* rows written since the last fsync */
    uint32_t log_dirty_ms;   /* when the first of them was written */

    SemaphoreHandle_t lock;
    QueueHandle_t queue;
    TaskHandle_t task;
    uint32_t started_ms;
    uint8_t phase;
    uint8_t cur_channel;
    bool ble_on;
    bool ble_active_now;  /* scan type of the running BLE session */
    bool wifi_on;
    esp_err_t ble_error;
    esp_err_t wifi_error;
    uint16_t rules_loaded;
    int16_t rules_bad_line;
    bool rules_file_found;
    bool log_failed;
} lk_engine_t;

/* Shared with callbacks. */
static portMUX_TYPE s_spin = portMUX_INITIALIZER_UNLOCKED;
static lk_engine_t *s_lk;
static QueueHandle_t s_queue;
static volatile bool s_accept;
static volatile bool s_stop;
static volatile bool s_task_done;
static volatile uint32_t s_ble_adverts;
static volatile uint32_t s_wifi_frames;
static volatile uint32_t s_dropped;
static lk_config_t s_cfg;          /* s_spin */
static uint32_t s_filter_mask;     /* s_spin: callback snapshot */
static uint8_t s_filter_min;       /* s_spin */

/* Hunt state (s_spin). s_hunt_on mirrors s_hunt.active for a lock-free
 * early-out in the receive callbacks. */
static volatile bool s_hunt_on;
static struct
{
    bool active;
    bool by_category;
    bool changed;
    uint8_t transport;
    uint8_t category;
    uint8_t channel;
    uint8_t addr[6];
    int8_t rssi;
    bool have_sample;
    uint32_t sample_ms;
    uint32_t samples;
    uint8_t lock_addr[6];   /* category hunt: current strongest member */
} s_hunt;

/* Per-callback dedupe caches: each is touched by exactly one radio task. */
static lk_seen_t s_seen_ble[LK_SEEN_CACHE];
static uint8_t s_seen_ble_i;
static lk_seen_t s_seen_wifi[LK_SEEN_CACHE];
static uint8_t s_seen_wifi_i;

uint32_t lk_now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000LL);
}

static void *lk_alloc_(size_t size)
{
    void *p = heap_caps_calloc(1, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if(p == NULL) p = calloc(1, size);
    return p;
}

/* ======================================================================== */
/* Receive path (radio task context)                                        */
/* ======================================================================== */

static bool lk_seen_recently_(lk_seen_t *cache, uint8_t *index, const uint8_t addr[6],
                              uint8_t category, uint8_t confidence, uint32_t now)
{
    for(size_t i = 0; i < LK_SEEN_CACHE; ++i)
    {
        lk_seen_t *e = &cache[i];
        if(e->ms != 0U && memcmp(e->addr, addr, 6) == 0 && e->category == category &&
           e->confidence == confidence)
        {
            if((uint32_t)(now - e->ms) < LK_DEDUPE_MS) return true;
            e->ms = now;
            return false;
        }
    }
    lk_seen_t *slot = &cache[*index % LK_SEEN_CACHE];
    *index = (uint8_t)((*index + 1U) % LK_SEEN_CACHE);
    memcpy(slot->addr, addr, 6);
    slot->category = category;
    slot->confidence = confidence;
    slot->ms = now == 0U ? 1U : now;
    return false;
}

/* Feed a fox-hunt sample. category is LK_CAT_NONE when unclassified;
 * channel is the Wi-Fi channel the frame arrived on (0 for BLE). */
static void lk_hunt_feed_(uint8_t transport, const uint8_t addr[6], int8_t rssi, uint8_t category,
                          uint8_t channel, uint32_t now)
{
    if(!s_hunt_on) return;
    portENTER_CRITICAL(&s_spin);
    if(s_hunt.active && s_hunt.transport == transport)
    {
        if(!s_hunt.by_category)
        {
            if(memcmp(addr, s_hunt.addr, 6) == 0)
            {
                s_hunt.rssi = rssi;
                s_hunt.sample_ms = now;
                s_hunt.have_sample = true;
                s_hunt.samples++;
                if(channel != 0U) s_hunt.channel = channel;
            }
        }
        else if(category == s_hunt.category)
        {
            /* Follow the strongest member. Another member takes over when it
             * is clearly louder (hysteresis stops two similar devices from
             * flapping) or when the current lock has gone quiet for 1.5 s. */
            const bool same = memcmp(addr, s_hunt.lock_addr, 6) == 0;
            const bool stale = !s_hunt.have_sample || (uint32_t)(now - s_hunt.sample_ms) > 1500U;
            if(same || stale || (int)rssi >= (int)s_hunt.rssi + LK_HUNT_SWITCH_DB)
            {
                memcpy(s_hunt.lock_addr, addr, 6);
                s_hunt.rssi = rssi;
                s_hunt.sample_ms = now;
                s_hunt.have_sample = true;
                s_hunt.samples++;
                if(channel != 0U) s_hunt.channel = channel;
            }
        }
    }
    portEXIT_CRITICAL(&s_spin);
}

static void lk_filter_snapshot_(uint32_t *mask, uint8_t *min_conf)
{
    portENTER_CRITICAL(&s_spin);
    *mask = s_filter_mask;
    *min_conf = s_filter_min;
    portEXIT_CRITICAL(&s_spin);
}

static void lk_enqueue_(const lk_obs_t *obs)
{
    const QueueHandle_t q = s_queue;
    if(q == NULL || !s_accept) return;
    if(xQueueSend(q, obs, 0) != pdTRUE) s_dropped++;
}

static void lk_ble_cb_(const esp_ble_gap_cb_param_t *p)
{
    if(p == NULL || p->scan_rst.search_evt != ESP_GAP_SEARCH_INQ_RES_EVT || !s_accept) return;
    const size_t adv_len = p->scan_rst.adv_data_len;
    const size_t rsp_len = p->scan_rst.scan_rsp_len;
    if(adv_len > 31U || rsp_len > 31U || adv_len + rsp_len > sizeof(p->scan_rst.ble_adv)) return;
    s_ble_adverts++;
    const uint32_t now = lk_now_ms();
    const uint8_t *mac = p->scan_rst.bda;
    const int8_t rssi = (int8_t)p->scan_rst.rssi;
    lk_result_t r;
    const bool hit = lk_classify_ble(p->scan_rst.ble_adv, adv_len, p->scan_rst.ble_adv + adv_len, rsp_len,
                                     mac, (uint8_t)p->scan_rst.ble_addr_type, &r);
    uint32_t mask = 0U;
    uint8_t min_conf = LK_CONF_STRONG;
    if(hit) lk_filter_snapshot_(&mask, &min_conf);
    /* A category hunt follows only matches graded like the device list. */
    const bool graded = hit && r.match.category < LK_CAT_COUNT && r.match.confidence >= min_conf;
    lk_hunt_feed_(LK_TR_BLE, mac, rssi, graded ? r.match.category : LK_CAT_NONE, 0U, now);
    if(!graded || (mask & (1UL << r.match.category)) == 0U) return;
    if(lk_seen_recently_(s_seen_ble, &s_seen_ble_i, mac, r.match.category, r.match.confidence, now)) return;
    lk_obs_t obs = {0};
    memcpy(obs.addr, mac, 6);
    obs.transport = LK_TR_BLE;
    obs.addr_type = (uint8_t)p->scan_rst.ble_addr_type;
    obs.category = r.match.category;
    obs.confidence = r.match.confidence;
    obs.rssi = rssi;
    obs.remote_id = r.remote_id && r.drone_id[0] != '\0';
    obs.evidence = r.match.evidence;
    (void)snprintf(obs.name, sizeof(obs.name), "%s", obs.remote_id ? r.drone_id : r.name);
    lk_enqueue_(&obs);
}

/* The channel a Wi-Fi transmitter is on: a beacon's DS Parameter Set when
 * it names a 2.4 GHz channel next to the one the frame arrived on (adjacent
 * 2.4 GHz channels overlap), else the channel the radio is tuned to. 5 GHz
 * channels do not overlap, so there the tuned channel is always right. */
static uint8_t lk_frame_channel_(uint8_t ds, uint8_t rx)
{
    if(ds == 0U || ds == rx || rx < 1U || rx > 13U || ds > 13U) return rx;
    const uint8_t gap = ds > rx ? (uint8_t)(ds - rx) : (uint8_t)(rx - ds);
    return gap <= 4U ? ds : rx;
}

static void lk_wifi_cb_(void *buffer, wifi_promiscuous_pkt_type_t type)
{
    if(buffer == NULL || !s_accept || (type != WIFI_PKT_MGMT && type != WIFI_PKT_DATA)) return;
    const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buffer;
    if(pkt->rx_ctrl.rx_state != 0U) return;
    size_t len = pkt->rx_ctrl.sig_len;
    if(len < 28U) return;
    len -= 4U; /* sig_len includes the FCS */
    s_wifi_frames++;
    const uint8_t *frame = pkt->payload;
    const uint32_t now = lk_now_ms();
    const int8_t rssi = (int8_t)pkt->rx_ctrl.rssi;
    lk_result_t r;
    const bool hit = lk_classify_wifi(frame, len, &r);
    uint32_t mask = 0U;
    uint8_t min_conf = LK_CONF_STRONG;
    if(hit) lk_filter_snapshot_(&mask, &min_conf);
    const bool graded = hit && r.match.category < LK_CAT_COUNT && r.match.confidence >= min_conf;
    const uint8_t channel = lk_frame_channel_(r.channel, (uint8_t)pkt->rx_ctrl.channel);
    if((frame[0] & 3U) == 0U)
        lk_hunt_feed_(LK_TR_WIFI, frame + 10, rssi, graded ? r.match.category : LK_CAT_NONE, channel, now);
    if(!graded || (mask & (1UL << r.match.category)) == 0U) return;
    if(lk_seen_recently_(s_seen_wifi, &s_seen_wifi_i, frame + 10, r.match.category, r.match.confidence, now))
        return;
    lk_obs_t obs = {0};
    memcpy(obs.addr, frame + 10, 6);
    obs.transport = LK_TR_WIFI;
    obs.category = r.match.category;
    obs.confidence = r.match.confidence;
    obs.channel = channel;
    obs.rssi = rssi;
    obs.remote_id = r.remote_id && r.drone_id[0] != '\0';
    obs.evidence = r.match.evidence;
    (void)snprintf(obs.name, sizeof(obs.name), "%s", obs.remote_id ? r.drone_id : r.name);
    lk_enqueue_(&obs);
}

/* ======================================================================== */
/* Radios (engine task)                                                     */
/* ======================================================================== */

static void lk_ble_stop_(lk_engine_t *e)
{
    if(!e->ble_on) return;
    (void)poom_ble_scan_stop();
    poom_ble_scan_register_cb(NULL);
    e->ble_on = false;
}

static esp_err_t lk_ble_start_(lk_engine_t *e, bool active)
{
    if(e->ble_on) return ESP_OK;
    /* LOOKOUT only listens: clear any connect-by-address/name target or
     * bonding left behind by another app so the shared GATT client can never
     * open a connection from our scan results. */
    poom_ble_gatt_client_set_remote_bda(NULL);
    poom_ble_gatt_client_set_remote_device_name(NULL);
    poom_ble_gatt_client_set_bonding(false);
    poom_ble_scan_set_uart_forward_enabled(false);
    poom_ble_scan_set_filter_type(BLE_SCAN_FILTER_ALLOW_ALL);
    /* Passive by default (Flock-You / AXEOFF style: no SCAN_REQ). Active
     * scanning also collects scan responses (names, extra service IDs). */
    poom_ble_scan_set_scan_type(active ? BLE_SCAN_TYPE_ACTIVE : BLE_SCAN_TYPE_PASSIVE);
    poom_ble_scan_register_cb(lk_ble_cb_);
    const esp_err_t err = poom_ble_scan_start();
    if(err != ESP_OK)
    {
        poom_ble_scan_register_cb(NULL);
        return err;
    }
    e->ble_on = true;
    e->ble_active_now = active;
    return ESP_OK;
}

static void lk_wifi_stop_(lk_engine_t *e)
{
    if(!e->wifi_on) return;
    (void)esp_wifi_set_promiscuous(false);
    (void)esp_wifi_set_promiscuous_rx_cb(NULL);
    (void)poom_wifi_ctrl_deinit();
    e->wifi_on = false;
}

static esp_err_t lk_wifi_start_(lk_engine_t *e, uint8_t first_channel)
{
    if(e->wifi_on) return ESP_OK;
    const wifi_promiscuous_filter_t filter = {
        .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA,
    };
    esp_err_t err = poom_wifi_ctrl_init_null();
    if(err != ESP_OK)
    {
        (void)poom_wifi_ctrl_deinit();
        return err;
    }
#if defined(CONFIG_IDF_TARGET_ESP32C5)
    (void)esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
#endif
    (void)esp_wifi_set_promiscuous(false);
    err = esp_wifi_set_promiscuous_filter(&filter);
    if(err == ESP_OK) err = esp_wifi_set_promiscuous_rx_cb(lk_wifi_cb_);
    if(err == ESP_OK) err = esp_wifi_set_promiscuous(true);
    if(err != ESP_OK)
    {
        (void)esp_wifi_set_promiscuous_rx_cb(NULL);
        (void)poom_wifi_ctrl_deinit();
        return err;
    }
    e->wifi_on = true;
    if(esp_wifi_set_channel(first_channel, WIFI_SECOND_CHAN_NONE) == ESP_OK) e->cur_channel = first_channel;
    return ESP_OK;
}


/* ======================================================================== */
/* Device table (engine task writes under `lock`)                           */
/* ======================================================================== */

#define LK_LOG_BATCH (8U)

static void lk_event_push_(lk_engine_t *e, const lk_device_t *d)
{
    lk_event_t *ev;
    if(e->event_count < LK_EVENT_RING)
    {
        ev = &e->events[(e->event_head + e->event_count) % LK_EVENT_RING];
        e->event_count++;
    }
    else
    {
        /* Ring full: overwrite the oldest event. */
        ev = &e->events[e->event_head];
        e->event_head = (uint8_t)((e->event_head + 1U) % LK_EVENT_RING);
    }
    ev->category = d->category;
    ev->confidence = d->confidence;
    ev->transport = d->transport;
    ev->rssi = d->rssi;
    memcpy(ev->addr, d->addr, 6);
    memcpy(ev->name, d->name, sizeof(ev->name));
}

/* Make room in a full table: the victim is the entry of the lowest type
 * priority, and among those the one silent the longest. Returns NULL when
 * every entry outranks the newcomer, which is then not tracked. */
static lk_device_t *lk_evict_(lk_engine_t *e, uint8_t newcomer_category, uint32_t now)
{
    size_t victim = 0;
    uint8_t victim_prio = 0;
    uint32_t victim_quiet = 0;
    for(size_t i = 0; i < e->device_count; ++i)
    {
        const lk_device_t *d = &e->devices[i];
        const uint8_t prio = lk_category_priority(d->category);
        const uint32_t quiet = (uint32_t)(now - d->last_ms);
        if(i == 0U || prio < victim_prio || (prio == victim_prio && quiet > victim_quiet))
        {
            victim = i;
            victim_prio = prio;
            victim_quiet = quiet;
        }
    }
    if(e->device_count == 0U || victim_prio > lk_category_priority(newcomer_category)) return NULL;
    return &e->devices[victim];
}

/* Returns true when the observation created a device or moved it to a new
 * category (an alert-worthy event); *out receives a copy for logging. */
static bool lk_ingest_(lk_engine_t *e, const lk_obs_t *o, uint32_t now, lk_device_t *out)
{
    lk_device_t *d = NULL;
    bool is_new = false;
    bool moved = false;
    for(size_t i = 0; i < e->device_count; ++i)
    {
        if(e->devices[i].transport == o->transport && memcmp(e->devices[i].addr, o->addr, 6) == 0)
        {
            d = &e->devices[i];
            break;
        }
    }
    if(d == NULL)
    {
        if(e->device_count < LK_MAX_DEVICES)
        {
            d = &e->devices[e->device_count++];
        }
        else
        {
            d = lk_evict_(e, o->category, now);
            if(d == NULL) return false;  /* full of more important devices */
        }
        memset(d, 0, sizeof(*d));
        memcpy(d->addr, o->addr, 6);
        d->transport = o->transport;
        d->first_ms = now;
        d->best_rssi = o->rssi;
        d->category = o->category;
        d->confidence = o->confidence;
        d->evidence = o->evidence;
        is_new = true;
    }
    else
    {
        /* Weaker packets never refresh a stronger classification. */
        const bool stronger = o->confidence > d->confidence ||
                              (o->confidence == d->confidence &&
                               lk_category_priority(o->category) > lk_category_priority(d->category));
        if(stronger)
        {
            moved = o->category != d->category;
            d->category = o->category;
            d->confidence = o->confidence;
            d->evidence = o->evidence;
        }
    }
    d->addr_type = o->addr_type;
    d->rssi = o->rssi;
    if(o->rssi > d->best_rssi) d->best_rssi = o->rssi;
    if(o->channel != 0U) d->channel = o->channel;
    d->remote_id = d->remote_id || o->remote_id;
    /* A decoded Remote ID basic ID is never replaced by a plain name. */
    if(o->name[0] != '\0' && (o->remote_id || !d->remote_id)) memcpy(d->name, o->name, sizeof(d->name));
    if(d->hits < UINT16_MAX) d->hits++;
    d->last_ms = now;
    if(is_new || moved)
    {
        lk_event_push_(e, d);
        *out = *d;
        return true;
    }
    return false;
}

/* ======================================================================== */
/* SD card: watch list + log                                                */
/* ======================================================================== */

static bool lk_sd_ready_(lk_engine_t *e)
{
    if(sd_card_is_mounted()) return true;
    /* Lean mount: LOOKOUT keeps at most one file open, and the radios need
     * the internal RAM more than extra FAT file slots do. */
    if(sd_card_mount_lean() != ESP_OK) return false;
    e->sd_mounted_by_us = true;
    return true;
}

static void lk_rules_load_(lk_engine_t *e)
{
    char path[64];
    if(!lk_sd_ready_(e)) return;
    (void)snprintf(path, sizeof(path), "%s%s", SD_CARD_PATH, LK_SD_RULES_FILE);
    FILE *f = fopen(path, "r");
    if(f == NULL) return;
    e->rules_file_found = true;
    /* Skip a UTF-8 byte-order mark (Excel's "CSV UTF-8"), so it neither
     * hides the first line nor counts toward its length. */
    unsigned char bom[3];
    if(fread(bom, 1, sizeof(bom), f) != sizeof(bom) || bom[0] != 0xefU || bom[1] != 0xbbU || bom[2] != 0xbfU)
        rewind(f);
    lk_rule_t *rules = lk_alloc_(sizeof(lk_rule_t) * LK_RULES_MAX);
    if(rules == NULL)
    {
        fclose(f);
        return;
    }
    char line[LK_RULE_LINE_MAX + 4U];   /* + CR LF NUL, one spare to spot longer lines */
    size_t count = 0;
    int line_no = 0;
    size_t total = 0;
    while(count < LK_RULES_MAX && fgets(line, sizeof(line), f) != NULL)
    {
        ++line_no;
        size_t len = strlen(line);
        total += len;
        if(total > LK_RULES_FILE_MAX) break;
        const bool complete = len > 0U && line[len - 1U] == '\n';
        if(!complete && !feof(f))
        {
            /* Longer than any valid line: skip the rest of it. */
            int c;
            while((c = fgetc(f)) != EOF && c != '\n') {}
            if(e->rules_bad_line == 0) e->rules_bad_line = (int16_t)line_no;
            continue;
        }
        while(len > 0U && (line[len - 1U] == '\n' || line[len - 1U] == '\r')) line[--len] = '\0';
        if(len > LK_RULE_LINE_MAX)
        {
            if(e->rules_bad_line == 0) e->rules_bad_line = (int16_t)line_no;
            continue;
        }
        const int rc = lk_rule_parse_line(line, &rules[count]);
        if(rc == 1) ++count;
        else if(rc < 0 && e->rules_bad_line == 0) e->rules_bad_line = (int16_t)line_no;
    }
    fclose(f);
    if(count == 0U)
    {
        free(rules);
        return;
    }
    e->rules = rules;
    e->rule_count = count;
    e->rules_loaded = (uint16_t)count;
    /* Installed before any radio starts, so no receive callback races this. */
    lk_rules_set(e->rules, e->rule_count);
    ESP_LOGI(TAG, "watch list: %u rules", (unsigned)count);
}

/* One quoted CSV field. Names come from the air, so a field that a
 * spreadsheet would read as a formula (= + - @ first) gets a leading quote
 * mark, as OWASP's CSV-injection guidance recommends. */
static void lk_csv_field_(FILE *f, const char *s)
{
    fputc('"', f);
    if(s != NULL && (*s == '=' || *s == '+' || *s == '-' || *s == '@')) fputc('\'', f);
    for(; s != NULL && *s != '\0'; ++s)
    {
        if(*s == '"') fputc('"', f);
        fputc(((unsigned char)*s >= 32U && (unsigned char)*s < 127U) ? *s : '?', f);
    }
    fputc('"', f);
}

static void lk_log_close_(lk_engine_t *e)
{
    if(e->log != NULL)
    {
        fclose(e->log);  /* FATFS commits the file on close */
        e->log = NULL;
    }
    e->log_dirty = false;
}

/* fflush() only hands rows to FATFS; fsync() commits them and the file size
 * to the card, so a power cut or a pulled card loses at most about a second. */
static void lk_log_sync_(lk_engine_t *e)
{
    if(e->log == NULL || !e->log_dirty) return;
    e->log_dirty = false;
    if(fsync(fileno(e->log)) != 0)
    {
        lk_log_close_(e);
        e->log_failed = true;
    }
}

static void lk_log_write_(lk_engine_t *e, const lk_device_t *d)
{
    if(e->log_failed) return;
    if(e->log == NULL)
    {
        char path[64];
        if(!lk_sd_ready_(e))
        {
            e->log_failed = true;
            return;
        }
        (void)sd_card_create_dir(LK_SD_DIR);
        (void)snprintf(path, sizeof(path), "%s%s", SD_CARD_PATH, LK_SD_LOG_FILE);
        e->log = fopen(path, "a");
        if(e->log == NULL)
        {
            e->log_failed = true;
            return;
        }
        /* FATFS only moves an append stream to the end on write, so seek
         * first: the header goes in once, when the file is new or empty. */
        if(fseek(e->log, 0, SEEK_END) == 0 && ftell(e->log) == 0)
            (void)fputs("uptime_ms,session_ms,radio,address,category,confidence,rssi,channel,name,evidence\n", e->log);
    }
    const uint32_t now = lk_now_ms();
    const int rc = fprintf(e->log, "%lu,%lu,%s,%02X:%02X:%02X:%02X:%02X:%02X,%s,%s,%d,%u,",
                           (unsigned long)now, (unsigned long)(now - e->started_ms),
                           d->transport == LK_TR_BLE ? "BLE" : "WIFI", d->addr[0], d->addr[1], d->addr[2],
                           d->addr[3], d->addr[4], d->addr[5], lk_category_key(d->category),
                           lk_confidence_name(d->confidence), d->rssi, (unsigned)d->channel);
    lk_csv_field_(e->log, d->name);
    fputc(',', e->log);
    lk_csv_field_(e->log, d->evidence);
    fputc('\n', e->log);
    if(rc < 0 || ferror(e->log) || fflush(e->log) != 0)
    {
        lk_log_close_(e);
        e->log_failed = true;
        return;
    }
    if(!e->log_dirty)
    {
        e->log_dirty = true;
        e->log_dirty_ms = now;
    }
}

/* ======================================================================== */
/* Engine task                                                              */
/* ======================================================================== */

typedef struct
{
    bool active;
    bool by_category;
    bool changed;
    bool have_sample;
    uint8_t transport;
    uint8_t category;
    uint8_t channel;
    uint32_t sample_ms;
} lk_hunt_view_t;

static void lk_hunt_view_(lk_hunt_view_t *v)
{
    portENTER_CRITICAL(&s_spin);
    v->active = s_hunt.active;
    v->by_category = s_hunt.by_category;
    v->changed = s_hunt.changed;
    v->have_sample = s_hunt.have_sample;
    v->transport = s_hunt.transport;
    v->category = s_hunt.category;
    v->channel = s_hunt.channel;
    v->sample_ms = s_hunt.sample_ms;
    s_hunt.changed = false;
    portEXIT_CRITICAL(&s_spin);
}

static size_t lk_add_channel_(uint8_t *list, size_t n, size_t cap, uint8_t channel)
{
    if(channel == 0U) return n;
    for(size_t k = 0; k < n; ++k)
    {
        if(list[k] == channel) return n;
    }
    if(n < cap) list[n++] = channel;
    return n;
}

/* Channels of a category's Wi-Fi members (type hunt). Only members graded
 * like the device list count, the same rule the hunt feed follows. Members
 * heard within LK_LIVE_MS are used; when none is live, every member is.
 * Returns false (and leaves *count alone) when the table is busy. */
static bool lk_category_channels_(lk_engine_t *e, uint8_t category, uint32_t now, uint8_t *out, size_t cap,
                                  size_t *count)
{
    uint32_t mask;
    uint8_t min_conf;
    size_t n = 0;
    lk_filter_snapshot_(&mask, &min_conf);
    (void)mask;
    if(xSemaphoreTake(e->lock, pdMS_TO_TICKS(100)) != pdTRUE) return false;
    for(int pass = 0; pass < 2 && n == 0U; ++pass)
    {
        for(size_t i = 0; i < e->device_count; ++i)
        {
            const lk_device_t *d = &e->devices[i];
            if(d->transport != LK_TR_WIFI || d->category != category || d->confidence < min_conf) continue;
            if(pass == 0 && (uint32_t)(now - d->last_ms) > LK_LIVE_MS) continue;
            n = lk_add_channel_(out, n, cap, d->channel);
        }
    }
    xSemaphoreGive(e->lock);
    *count = n;
    return true;
}

enum { LK_WANT_NONE = 0, LK_WANT_BLE, LK_WANT_WIFI };

static void lk_task_(void *arg)
{
    lk_engine_t *e = arg;
    uint8_t hunt_channels[24];
    size_t hunt_channel_count = 0;
    uint32_t hunt_started = 0;
    uint32_t hunt_rebuilt = 0;
    uint32_t hunt_hops = 0;
    uint32_t window_start = 0;
    uint32_t window_ms = 0;
    uint32_t last_hop = 0;
    uint32_t ble_failed_at = 0;
    uint32_t wifi_failed_at = 0;
    bool ble_retry_wait = false;  /* a failed start waits LK_RETRY_MS */
    bool wifi_retry_wait = false;
    size_t hop_index = 0;
    size_t sweep_index = 0;       /* type hunt: discovery position in the full list */
    bool ble_turn = true;         /* BLE first: trackers and Axon land fastest */
    bool was_hunting = false;
    bool was_both = false;
    lk_device_t pending[LK_LOG_BATCH];

    /* Every timer below is an unsigned "time since", so none of them breaks
     * when the millisecond uptime passes 2^31 or wraps after 49.7 days. */
    e->phase = LK_PHASE_STARTING;
    lk_rules_load_(e);
    s_accept = true;

    while(!s_stop)
    {
        uint32_t now = lk_now_ms();
        lk_config_t cfg;
        portENTER_CRITICAL(&s_spin);
        cfg = s_cfg;
        portEXIT_CRITICAL(&s_spin);
        if(!cfg.sd_log && e->log != NULL) lk_log_close_(e);

        lk_hunt_view_t hunt;
        lk_hunt_view_(&hunt);
        if(hunt.changed)
        {
            hunt_started = now;
            hunt_channel_count = 0;
            hunt_hops = 0;
        }
        if(hunt.active && hunt.by_category && hunt.transport == LK_TR_WIFI &&
           (hunt.changed || (uint32_t)(now - hunt_rebuilt) >= LK_HUNT_REBUILD_MS))
        {
            /* Where the type's members are, plus where the followed member was
             * last heard. Rebuilt every 2 s, so members on new channels join. */
            size_t n = 0;
            if(lk_category_channels_(e, hunt.category, now, hunt_channels, sizeof(hunt_channels), &n))
            {
                hunt_channel_count = lk_add_channel_(hunt_channels, n, sizeof(hunt_channels), hunt.channel);
                hunt_rebuilt = now;
            }
        }

        const uint8_t *list = s_channels_24;
        size_t list_len = sizeof(s_channels_24);
#if defined(CONFIG_IDF_TARGET_ESP32C5)
        if(cfg.wifi_5ghz)
        {
            list = s_channels_dual;
            list_len = sizeof(s_channels_dual);
        }
#endif

        /* ---- Decide which radio runs and how Wi-Fi hops. ---- */
        uint8_t want = LK_WANT_NONE;
        const uint8_t *channels = list;
        size_t channel_count = list_len;
        uint8_t fixed_channel = 0;
        bool discover = false;
        bool both = false;
        if(hunt.active)
        {
            want = hunt.transport == LK_TR_BLE ? LK_WANT_BLE : LK_WANT_WIFI;
            if(want == LK_WANT_WIFI)
            {
                const uint32_t quiet = hunt.have_sample ? (uint32_t)(now - hunt.sample_ms)
                                                        : (uint32_t)(now - hunt_started);
                if(!hunt.by_category && hunt.channel != 0U && quiet <= LK_HUNT_SWEEP_MS)
                {
                    /* Lock onto the target's channel; re-locks wherever it is heard. */
                    fixed_channel = hunt.channel;
                }
                else if(hunt.by_category && hunt_channel_count > 0U && quiet <= LK_HUNT_SWEEP_MS)
                {
                    channels = hunt_channels;
                    channel_count = hunt_channel_count;
                    discover = true;
                }
                /* Otherwise sweep the full list until the target is heard again. */
            }
        }
        else if(cfg.radios == LK_RADIOS_BLE)
        {
            want = LK_WANT_BLE;
        }
        else if(cfg.radios == LK_RADIOS_WIFI)
        {
            want = LK_WANT_WIFI;
        }
        else
        {
            both = true;
            if(was_hunting || !was_both)
            {
                window_start = now;
                window_ms = ble_turn ? LK_BLE_WINDOW_MS : LK_WIFI_WINDOW_MS;
            }
            else if((uint32_t)(now - window_start) >= window_ms)
            {
                ble_turn = !ble_turn;
                window_start = now;
                window_ms = ble_turn ? LK_BLE_WINDOW_MS : LK_WIFI_WINDOW_MS;
            }
            want = ble_turn ? LK_WANT_BLE : LK_WANT_WIFI;
        }
        was_hunting = hunt.active;
        was_both = both;

        /* ---- Apply: always bring the other radio fully down first. ---- */
        if(e->ble_on && e->ble_active_now != cfg.ble_active)
        {
            /* Scan type changed in SETTINGS: restart BLE with the new type. */
            e->phase = LK_PHASE_SWITCHING;
            lk_ble_stop_(e);
        }
        if(want != LK_WANT_BLE && e->ble_on)
        {
            e->phase = LK_PHASE_SWITCHING;
            lk_ble_stop_(e);
        }
        if(want != LK_WANT_WIFI && e->wifi_on)
        {
            e->phase = LK_PHASE_SWITCHING;
            lk_wifi_stop_(e);
        }
        if(want == LK_WANT_BLE && !e->ble_on && (!ble_retry_wait || (uint32_t)(now - ble_failed_at) >= LK_RETRY_MS))
        {
            e->phase = LK_PHASE_SWITCHING;
            e->ble_error = lk_ble_start_(e, cfg.ble_active);
            ble_retry_wait = e->ble_error != ESP_OK;
            if(ble_retry_wait)
            {
                ESP_LOGW(TAG, "BLE start failed: %s", esp_err_to_name(e->ble_error));
                ble_failed_at = lk_now_ms();
                if(both)
                {
                    /* Give the window to Wi-Fi instead of idling. */
                    ble_turn = false;
                    window_start = ble_failed_at;
                    window_ms = LK_WIFI_WINDOW_MS;
                }
            }
        }
        else if(want == LK_WANT_WIFI && !e->wifi_on &&
                (!wifi_retry_wait || (uint32_t)(now - wifi_failed_at) >= LK_RETRY_MS))
        {
            e->phase = LK_PHASE_SWITCHING;
            if(hop_index >= channel_count) hop_index = 0;
            const uint8_t first = fixed_channel != 0U ? fixed_channel : channels[hop_index];
            e->wifi_error = lk_wifi_start_(e, first);
            wifi_retry_wait = e->wifi_error != ESP_OK;
            if(wifi_retry_wait)
            {
                ESP_LOGW(TAG, "Wi-Fi start failed: %s", esp_err_to_name(e->wifi_error));
                wifi_failed_at = lk_now_ms();
                if(both)
                {
                    ble_turn = true;
                    window_start = wifi_failed_at;
                    window_ms = LK_BLE_WINDOW_MS;
                }
            }
            last_hop = lk_now_ms();
        }
        e->phase = e->ble_on ? LK_PHASE_BLE : e->wifi_on ? LK_PHASE_WIFI : LK_PHASE_SWITCHING;

        /* ---- Channel hopping / locking. The current channel only changes
         * when the radio accepted the new one. ---- */
        if(e->wifi_on)
        {
            now = lk_now_ms();
            if(fixed_channel != 0U)
            {
                if(e->cur_channel != fixed_channel && esp_wifi_set_channel(fixed_channel, WIFI_SECOND_CHAN_NONE) == ESP_OK)
                    e->cur_channel = fixed_channel;
            }
            else if((uint32_t)(now - last_hop) >= LK_HOP_MS && channel_count > 0U)
            {
                uint8_t next;
                if(discover && ++hunt_hops % LK_HUNT_DISCOVER == 0U)
                {
                    /* A type hunt visits the full list now and then, so a
                     * member on another channel can be found. */
                    sweep_index = (sweep_index + 1U) % list_len;
                    next = list[sweep_index];
                }
                else
                {
                    hop_index = (hop_index + 1U) % channel_count;
                    next = channels[hop_index];
                }
                if(esp_wifi_set_channel(next, WIFI_SECOND_CHAN_NONE) == ESP_OK) e->cur_channel = next;
                last_hop = now;
            }
        }

        /* ---- Drain observations until the next scheduling point. A pass
         * stops early once LK_LOG_BATCH new devices are waiting for the SD
         * log, so every new device is logged; the rest stay queued. ---- */
        size_t pending_count = 0;
        size_t drained = 0;
        lk_obs_t obs;
        TickType_t wait = pdMS_TO_TICKS((e->wifi_on && fixed_channel == 0U) ? 40U : 100U);
        bool locked = false;
        while(!s_stop && drained < LK_DRAIN_MAX && pending_count < LK_LOG_BATCH &&
              xQueueReceive(e->queue, &obs, wait) == pdTRUE)
        {
            ++drained;
            if(!locked)
            {
                if(xSemaphoreTake(e->lock, pdMS_TO_TICKS(100)) != pdTRUE)
                {
                    (void)xQueueSendToFront(e->queue, &obs, 0);   /* keep it for the next pass */
                    break;
                }
                locked = true;
            }
            if(obs.transport == LK_TR_WIFI && obs.channel == 0U) obs.channel = e->cur_channel;
            lk_device_t copy;
            if(lk_ingest_(e, &obs, lk_now_ms(), &copy)) pending[pending_count++] = copy;
            wait = 0;
        }
        if(locked) xSemaphoreGive(e->lock);
        /* SD writes happen outside the table lock so the screen never waits on the card. */
        if(cfg.sd_log)
        {
            for(size_t i = 0; i < pending_count; ++i) lk_log_write_(e, &pending[i]);
            if(e->log_dirty && (uint32_t)(lk_now_ms() - e->log_dirty_ms) >= LK_LOG_SYNC_MS) lk_log_sync_(e);
        }
    }

    /* Teardown: stop accepting, then bring the radios down. */
    s_accept = false;
    lk_ble_stop_(e);
    lk_wifi_stop_(e);
    lk_log_close_(e);
    e->phase = LK_PHASE_IDLE;
    s_task_done = true;
    vTaskDelete(NULL);
}

/* ======================================================================== */
/* Public API                                                               */
/* ======================================================================== */

static void lk_apply_filter_(const lk_config_t *cfg)
{
    s_filter_mask = cfg->category_mask & LK_CAT_MASK_ALL;
    s_filter_min = cfg->min_confidence < LK_CONF_WEAK ? LK_CONF_WEAK
                 : cfg->min_confidence > LK_CONF_STRONG ? LK_CONF_STRONG : cfg->min_confidence;
}

static void lk_free_engine_(lk_engine_t *e)
{
    if(e->queue) vQueueDelete(e->queue);
    if(e->lock) vSemaphoreDelete(e->lock);
    free(e->rules);
    free(e->devices);
    free(e);
}

/* Frees a stopped engine. Only call once its task has finished. */
static void lk_engine_reap_(lk_engine_t *e)
{
    /* Let any receive callback that passed the s_accept check finish. */
    vTaskDelay(pdMS_TO_TICKS(50));
    s_queue = NULL;
    lk_rules_set(NULL, 0);
    if(e->sd_mounted_by_us) (void)sd_card_unmount();
    portENTER_CRITICAL(&s_spin);
    memset(&s_hunt, 0, sizeof(s_hunt));
    s_hunt_on = false;
    s_lk = NULL;
    portEXIT_CRITICAL(&s_spin);
    lk_free_engine_(e);
}

esp_err_t lk_engine_start(const lk_config_t *cfg)
{
    if(cfg == NULL) return ESP_ERR_INVALID_ARG;
    if(s_lk != NULL)
    {
        /* An earlier stop timed out: finish it now if its task is done. */
        if(!s_task_done) return ESP_ERR_INVALID_STATE;
        lk_engine_reap_(s_lk);
    }
    lk_engine_t *e = lk_alloc_(sizeof(*e));
    if(e == NULL) return ESP_ERR_NO_MEM;
    e->devices = lk_alloc_(sizeof(lk_device_t) * LK_MAX_DEVICES);
    e->lock = xSemaphoreCreateMutex();
    e->queue = xQueueCreate(LK_QUEUE_DEPTH, sizeof(lk_obs_t));
    if(e->devices == NULL || e->lock == NULL || e->queue == NULL)
    {
        lk_free_engine_(e);
        return ESP_ERR_NO_MEM;
    }
    e->started_ms = lk_now_ms();
    e->ble_error = ESP_OK;
    e->wifi_error = ESP_OK;
    memset(s_seen_ble, 0, sizeof(s_seen_ble));
    memset(s_seen_wifi, 0, sizeof(s_seen_wifi));
    s_seen_ble_i = 0;
    s_seen_wifi_i = 0;
    s_ble_adverts = 0;
    s_wifi_frames = 0;
    s_dropped = 0;

    portENTER_CRITICAL(&s_spin);
    s_cfg = *cfg;
    lk_apply_filter_(cfg);
    memset(&s_hunt, 0, sizeof(s_hunt));
    s_hunt_on = false;
    portEXIT_CRITICAL(&s_spin);

    s_stop = false;
    s_task_done = false;
    s_accept = false;
    s_queue = e->queue;
    s_lk = e;
    if(xTaskCreate(lk_task_, "lookout", LK_TASK_STACK, e, LK_TASK_PRIO, &e->task) != pdPASS)
    {
        s_lk = NULL;
        s_queue = NULL;
        lk_free_engine_(e);
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

esp_err_t lk_engine_stop(void)
{
    lk_engine_t *e = s_lk;
    if(e == NULL) return ESP_OK;
    s_stop = true;
    const uint32_t start = lk_now_ms();
    while(!s_task_done && (uint32_t)(lk_now_ms() - start) < LK_STOP_WAIT_MS) vTaskDelay(pdMS_TO_TICKS(20));
    s_accept = false;
    if(!s_task_done)
    {
        /* Never free memory a running task may still touch. The next stop
         * or start finishes the cleanup once the task is done. */
        ESP_LOGE(TAG, "engine task did not stop in time");
        return ESP_ERR_TIMEOUT;
    }
    lk_engine_reap_(e);
    return ESP_OK;
}

bool lk_engine_running(void)
{
    return s_lk != NULL;
}

void lk_engine_set_config(const lk_config_t *cfg)
{
    if(cfg == NULL) return;
    portENTER_CRITICAL(&s_spin);
    s_cfg = *cfg;
    lk_apply_filter_(cfg);
    portEXIT_CRITICAL(&s_spin);
}

void lk_engine_get_config(lk_config_t *out)
{
    if(out == NULL) return;
    portENTER_CRITICAL(&s_spin);
    *out = s_cfg;
    portEXIT_CRITICAL(&s_spin);
}

void lk_engine_clear(void)
{
    lk_engine_t *e = s_lk;
    if(e == NULL) return;
    if(xSemaphoreTake(e->lock, pdMS_TO_TICKS(500)) != pdTRUE) return;
    e->device_count = 0;
    e->event_count = 0;
    e->event_head = 0;
    xSemaphoreGive(e->lock);
}

static bool lk_visible_(const lk_device_t *d, uint32_t mask, uint8_t min_conf)
{
    return d->category < LK_CAT_COUNT && (mask & (1UL << d->category)) != 0U && d->confidence >= min_conf;
}

bool lk_engine_counts(uint16_t counts[LK_CAT_COUNT], uint32_t *live_mask, uint32_t *total)
{
    lk_engine_t *e = s_lk;
    if(e == NULL || counts == NULL) return false;
    if(xSemaphoreTake(e->lock, pdMS_TO_TICKS(50)) != pdTRUE) return false;
    uint32_t mask;
    uint8_t min_conf;
    uint32_t live = 0;
    uint32_t sum = 0;
    lk_filter_snapshot_(&mask, &min_conf);
    memset(counts, 0, sizeof(uint16_t) * LK_CAT_COUNT);
    const uint32_t now = lk_now_ms();
    for(size_t i = 0; i < e->device_count; ++i)
    {
        const lk_device_t *d = &e->devices[i];
        if(!lk_visible_(d, mask, min_conf)) continue;
        counts[d->category]++;
        sum++;
        if((uint32_t)(now - d->last_ms) <= LK_LIVE_MS) live |= 1UL << d->category;
    }
    xSemaphoreGive(e->lock);
    if(live_mask != NULL) *live_mask = live;
    if(total != NULL) *total = sum;
    return true;
}

static uint32_t s_sort_now; /* only used by lk_device_cmp_ under qsort */

static int lk_device_cmp_(const void *a, const void *b)
{
    const lk_device_t *x = a;
    const lk_device_t *y = b;
    const bool lx = (uint32_t)(s_sort_now - x->last_ms) <= LK_LIVE_MS;
    const bool ly = (uint32_t)(s_sort_now - y->last_ms) <= LK_LIVE_MS;
    if(lx != ly) return lx ? -1 : 1;
    const uint8_t px = lk_category_priority(x->category);
    const uint8_t py = lk_category_priority(y->category);
    if(px != py) return px > py ? -1 : 1;
    /* Best RSSI rather than the latest sample keeps rows from jumping. */
    if(x->best_rssi != y->best_rssi) return x->best_rssi > y->best_rssi ? -1 : 1;
    return memcmp(x->addr, y->addr, 6);
}

int lk_engine_devices(uint8_t category, lk_device_t *out, size_t cap)
{
    size_t n = 0;
    lk_engine_t *e = s_lk;
    if(e == NULL || out == NULL || cap == 0U) return -1;
    /* Only the UI task lists devices, so the shared comparison clock is safe. */
    s_sort_now = lk_now_ms();
    if(xSemaphoreTake(e->lock, pdMS_TO_TICKS(50)) != pdTRUE) return -1;
    uint32_t mask;
    uint8_t min_conf;
    lk_filter_snapshot_(&mask, &min_conf);
    for(size_t i = 0; i < e->device_count; ++i)
    {
        const lk_device_t *d = &e->devices[i];
        if(!lk_visible_(d, mask, min_conf)) continue;
        if(category != LK_CAT_NONE && d->category != category) continue;
        if(n < cap)
        {
            out[n++] = *d;
            continue;
        }
        /* More devices than fit: keep the best `cap` (live, priority, RSSI). */
        size_t worst = 0;
        for(size_t k = 1; k < n; ++k)
        {
            if(lk_device_cmp_(&out[k], &out[worst]) > 0) worst = k;
        }
        if(lk_device_cmp_(d, &out[worst]) < 0) out[worst] = *d;
    }
    xSemaphoreGive(e->lock);
    qsort(out, n, sizeof(*out), lk_device_cmp_);
    return (int)n;
}

int lk_engine_device(uint8_t transport, const uint8_t addr[6], lk_device_t *out)
{
    int found = 0;
    lk_engine_t *e = s_lk;
    if(e == NULL || addr == NULL || out == NULL) return -1;
    if(xSemaphoreTake(e->lock, pdMS_TO_TICKS(50)) != pdTRUE) return -1;
    for(size_t i = 0; i < e->device_count; ++i)
    {
        if(e->devices[i].transport == transport && memcmp(e->devices[i].addr, addr, 6) == 0)
        {
            *out = e->devices[i];
            found = 1;
            break;
        }
    }
    xSemaphoreGive(e->lock);
    return found;
}

bool lk_engine_pop_event(lk_event_t *out)
{
    bool got = false;
    lk_engine_t *e = s_lk;
    if(e == NULL || out == NULL) return false;
    if(xSemaphoreTake(e->lock, pdMS_TO_TICKS(20)) != pdTRUE) return false;
    if(e->event_count > 0U)
    {
        *out = e->events[e->event_head];
        e->event_head = (uint8_t)((e->event_head + 1U) % LK_EVENT_RING);
        e->event_count--;
        got = true;
    }
    xSemaphoreGive(e->lock);
    return got;
}

void lk_engine_stats(lk_stats_t *out)
{
    if(out == NULL) return;
    memset(out, 0, sizeof(*out));
    lk_engine_t *e = s_lk;
    if(e == NULL) return;
    out->phase = e->phase;
    out->channel = e->wifi_on ? e->cur_channel : 0U;
    out->ble_adverts = s_ble_adverts;
    out->wifi_frames = s_wifi_frames;
    out->dropped = s_dropped;
    out->devices = (uint16_t)e->device_count;
    out->rules_loaded = e->rules_loaded;
    out->rules_bad_line = e->rules_bad_line;
    out->rules_file_found = e->rules_file_found;
    out->log_active = e->log != NULL;
    out->log_failed = e->log_failed;
    out->ble_error = e->ble_error;
    out->wifi_error = e->wifi_error;
    out->elapsed_ms = lk_now_ms() - e->started_ms;
}

esp_err_t lk_engine_hunt_device(uint8_t transport, const uint8_t addr[6], uint8_t channel)
{
    if(s_lk == NULL) return ESP_ERR_INVALID_STATE;
    if(addr == NULL || transport > LK_TR_WIFI) return ESP_ERR_INVALID_ARG;
    portENTER_CRITICAL(&s_spin);
    memset(&s_hunt, 0, sizeof(s_hunt));
    s_hunt.active = true;
    s_hunt.by_category = false;
    s_hunt.transport = transport;
    s_hunt.category = LK_CAT_NONE;
    s_hunt.channel = transport == LK_TR_WIFI ? channel : 0U;
    memcpy(s_hunt.addr, addr, 6);
    memcpy(s_hunt.lock_addr, addr, 6);
    s_hunt.changed = true;
    s_hunt_on = true;
    portEXIT_CRITICAL(&s_spin);
    return ESP_OK;
}

esp_err_t lk_engine_hunt_category(uint8_t category)
{
    lk_engine_t *e = s_lk;
    if(e == NULL) return ESP_ERR_INVALID_STATE;
    if(category >= LK_CAT_COUNT) return ESP_ERR_INVALID_ARG;
    /* Use the radio of the category's strongest recent graded member (BLE on
     * a tie); members below MIN MATCH never feed the hunt, so they never
     * choose its radio either. */
    int best_ble = -1000;
    int best_wifi = -1000;
    uint32_t mask;
    uint8_t min_conf;
    lk_filter_snapshot_(&mask, &min_conf);
    (void)mask;
    if(xSemaphoreTake(e->lock, pdMS_TO_TICKS(100)) == pdTRUE)
    {
        const uint32_t now = lk_now_ms();
        for(size_t i = 0; i < e->device_count; ++i)
        {
            const lk_device_t *d = &e->devices[i];
            if(d->category != category || d->confidence < min_conf) continue;
            const int score = d->rssi - (((uint32_t)(now - d->last_ms) > LK_LIVE_MS) ? 40 : 0);
            if(d->transport == LK_TR_BLE) best_ble = score > best_ble ? score : best_ble;
            else best_wifi = score > best_wifi ? score : best_wifi;
        }
        xSemaphoreGive(e->lock);
    }
    const uint8_t transport = best_wifi > best_ble ? LK_TR_WIFI : LK_TR_BLE;
    portENTER_CRITICAL(&s_spin);
    memset(&s_hunt, 0, sizeof(s_hunt));
    s_hunt.active = true;
    s_hunt.by_category = true;
    s_hunt.transport = transport;
    s_hunt.category = category;
    s_hunt.changed = true;
    s_hunt_on = true;
    portEXIT_CRITICAL(&s_spin);
    return ESP_OK;
}

void lk_engine_hunt_stop(void)
{
    portENTER_CRITICAL(&s_spin);
    const bool was = s_hunt.active;
    memset(&s_hunt, 0, sizeof(s_hunt));
    s_hunt.changed = was;
    s_hunt_on = false;
    portEXIT_CRITICAL(&s_spin);
}

void lk_engine_hunt_status(lk_hunt_status_t *out)
{
    if(out == NULL) return;
    const uint32_t now = lk_now_ms();
    portENTER_CRITICAL(&s_spin);
    out->active = s_hunt.active;
    out->by_category = s_hunt.by_category;
    out->transport = s_hunt.transport;
    out->category = s_hunt.category;
    out->channel = s_hunt.channel;
    memcpy(out->addr, s_hunt.by_category ? s_hunt.lock_addr : s_hunt.addr, 6);
    out->rssi = s_hunt.rssi;
    out->have_sample = s_hunt.have_sample;
    out->age_ms = s_hunt.have_sample ? (uint32_t)(now - s_hunt.sample_ms) : UINT32_MAX;
    out->samples = s_hunt.samples;
    portEXIT_CRITICAL(&s_spin);
}
