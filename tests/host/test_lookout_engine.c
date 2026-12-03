// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM
//
// Host test for the LOOKOUT radio engine (applications/poom_lookout/src/
// poom_lookout.c). It includes the engine with fake BLE, Wi-Fi, SD card and
// FreeRTOS layers and the real classifier, then drives the engine task on a
// fake clock:
//   - BLE and Wi-Fi windows alternate and never overlap; hop timing; 5 GHz;
//   - a failed radio hands its window to the other one and retries;
//   - adverts are graded (MIN MATCH) before they count, alert or feed a
//     category hunt; category hunts switch members with hysteresis;
//   - a Wi-Fi device hunt locks the channel, then sweeps when quiet;
//   - a type hunt adds channels where members turn up; Wi-Fi channels come
//     from the beacon only when they are plausible;
//   - device listing keeps the best entries when a type has more devices
//     than fit; eviction order; table lookups report busy vs gone;
//   - the SD watch list loads (BOM, long lines), every new device and type
//     change is logged, the CSV header is written once per file even with
//     FATFS-style append streams, rows are committed with fsync, formulas
//     are defused, and a card failure stops the log;
//   - timers keep working past 2^31 ms of uptime and across the 2^32 wrap;
//   - a stop that times out is finished by the next stop or start.
//
// Run it from an output folder: the fake SD card is the folder "lookout_sd"
// in the current directory. See tests/host/run_lookout_tests.ps1 (Windows /
// PowerShell) or tests/host/run_lookout_tests.sh.

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef _WIN32
#include <direct.h>
#define lk_test_mkdir_(p) _mkdir(p)
#else
#define lk_test_mkdir_(p) mkdir((p), 0755)
#endif

#include "esp_gap_ble_api.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "poom_ble_gatt_client.h"
#include "poom_ble_scan.h"
#include "poom_lookout.h"
#include "poom_wifi_ctrl.h"
#include "sd_card.h"

int64_t g_fake_us = 50LL * 1000000LL;  /* 50 s of uptime */

static int s_failures;
static int s_checks;
#define CHECK(cond)                                                                 \
    do                                                                              \
    {                                                                               \
        ++s_checks;                                                                 \
        if(!(cond))                                                                 \
        {                                                                           \
            ++s_failures;                                                           \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                           \
    } while(0)

static uint32_t fake_ms_(void)
{
    return (uint32_t)(g_fake_us / 1000LL);
}

/* Put the fake clock at a given uptime in milliseconds (64-bit). */
static void set_uptime_ms_(int64_t ms)
{
    g_fake_us = ms * 1000LL;
}

/* ======================================================================== */
/* Radio timeline                                                           */
/* ======================================================================== */

enum { EV_BLE_ON = 1, EV_BLE_OFF, EV_WIFI_ON, EV_WIFI_OFF, EV_CHANNEL };

typedef struct
{
    uint32_t ms;
    uint8_t kind;
    uint8_t arg;
} radio_ev_t;

static radio_ev_t s_tl[4096];
static size_t s_tl_n;
static bool s_ble_on;
static bool s_wifi_on;
static bool s_promisc;
static int s_overlaps;
static int s_ble_attempts;
static int s_wifi_attempts;
static esp_err_t s_ble_start_rc;
static esp_err_t s_wifi_init_rc;
static uint8_t s_cur_ch;          /* channel the fake radio is tuned to */
static uint8_t s_bad_channel;     /* esp_wifi_set_channel refuses this one */
static int s_scan_type = -1;
static poom_ble_scan_result_cb_t s_ble_cb;
static wifi_promiscuous_cb_t s_wifi_cb;
static bool s_gatt_target_cleared;
static bool s_bonding;

static void tl_(uint8_t kind, uint8_t arg)
{
    if(s_tl_n < sizeof(s_tl) / sizeof(s_tl[0])) s_tl[s_tl_n++] = (radio_ev_t){fake_ms_(), kind, arg};
}

void poom_ble_scan_register_cb(poom_ble_scan_result_cb_t cb) { s_ble_cb = cb; }
void poom_ble_scan_set_filter_type(esp_ble_scan_filter_t t) { (void)t; }
void poom_ble_scan_set_scan_type(esp_ble_scan_type_t t) { s_scan_type = t; }
void poom_ble_scan_set_uart_forward_enabled(bool en) { (void)en; }
esp_err_t poom_ble_scan_start(void)
{
    s_ble_attempts++;
    if(s_ble_start_rc != ESP_OK) return s_ble_start_rc;
    if(s_wifi_on) s_overlaps++;
    s_ble_on = true;
    tl_(EV_BLE_ON, (uint8_t)s_scan_type);
    return ESP_OK;
}
esp_err_t poom_ble_scan_stop(void)
{
    if(s_ble_on) tl_(EV_BLE_OFF, 0);
    s_ble_on = false;
    return ESP_OK;
}
void poom_ble_gatt_client_set_remote_bda(const uint8_t bda[6]) { s_gatt_target_cleared = bda == NULL; }
void poom_ble_gatt_client_set_remote_device_name(const char *name) { (void)name; }
void poom_ble_gatt_client_set_bonding(bool enable) { s_bonding = enable; }

esp_err_t poom_wifi_ctrl_init_null(void)
{
    s_wifi_attempts++;
    if(s_wifi_init_rc != ESP_OK) return s_wifi_init_rc;
    if(s_ble_on) s_overlaps++;
    s_wifi_on = true;
    tl_(EV_WIFI_ON, 0);
    return ESP_OK;
}
esp_err_t poom_wifi_ctrl_deinit(void)
{
    if(s_wifi_on) tl_(EV_WIFI_OFF, 0);
    s_wifi_on = false;
    return ESP_OK;
}
esp_err_t esp_wifi_set_promiscuous(bool en)
{
    s_promisc = en;
    return ESP_OK;
}
esp_err_t esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb)
{
    s_wifi_cb = cb;
    return ESP_OK;
}
esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t *f)
{
    (void)f;
    return ESP_OK;
}
esp_err_t esp_wifi_set_channel(uint8_t primary, wifi_second_chan_t second)
{
    (void)second;
    if(primary == 0U || primary == s_bad_channel) return ESP_ERR_INVALID_ARG;
    s_cur_ch = primary;
    tl_(EV_CHANNEL, primary);
    return ESP_OK;
}
esp_err_t esp_wifi_set_band_mode(wifi_band_mode_t mode)
{
    (void)mode;
    return ESP_OK;
}

/* ======================================================================== */
/* SD card (a host folder)                                                  */
/* ======================================================================== */

static bool s_sd_mounted;
static int s_sd_unmounts;
static esp_err_t s_sd_mount_rc;

esp_err_t sd_card_mount_lean(void)
{
    if(s_sd_mount_rc != ESP_OK) return s_sd_mount_rc;
    s_sd_mounted = true;
    return ESP_OK;
}
esp_err_t sd_card_unmount(void)
{
    s_sd_mounted = false;
    s_sd_unmounts++;
    return ESP_OK;
}
bool sd_card_is_mounted(void) { return s_sd_mounted; }
esp_err_t sd_card_create_dir(const char *dir)
{
    char path[256];
    snprintf(path, sizeof(path), "%s%s", SD_CARD_PATH, dir);
    return (lk_test_mkdir_(path) == 0 || errno == EEXIST) ? ESP_OK : ESP_FAIL;
}

/* ======================================================================== */
/* FreeRTOS                                                                 */
/* ======================================================================== */

struct lk_fake_queue
{
    size_t item;
    size_t cap;
    size_t head;
    size_t count;
    uint8_t *buf;
};

struct lk_fake_mutex
{
    int held;
};

static void (*s_on_wait)(void);   /* test hook: radio traffic while the engine waits */
static int64_t s_stop_at_us = -1; /* run_for_: stop the engine task at this fake time */
static int s_lock_fail;           /* next N takes fail (busy) */
static bool s_lock_busy;

QueueHandle_t xQueueCreate(UBaseType_t len, UBaseType_t item)
{
    struct lk_fake_queue *q = calloc(1, sizeof(*q));
    q->item = item;
    q->cap = len;
    q->buf = calloc(len, item);
    return q;
}

BaseType_t xQueueSend(QueueHandle_t q, const void *item, TickType_t wait)
{
    (void)wait;
    if(q == NULL || q->count == q->cap) return pdFALSE;
    memcpy(q->buf + ((q->head + q->count) % q->cap) * q->item, item, q->item);
    q->count++;
    return pdTRUE;
}

BaseType_t xQueueSendToFront(QueueHandle_t q, const void *item, TickType_t wait)
{
    (void)wait;
    if(q == NULL || q->count == q->cap) return pdFALSE;
    q->head = (q->head + q->cap - 1U) % q->cap;
    memcpy(q->buf + q->head * q->item, item, q->item);
    q->count++;
    return pdTRUE;
}

/* Forward: the engine's stop flag (the engine is included below). */
static void engine_request_stop_(void);

BaseType_t xQueueReceive(QueueHandle_t q, void *item, TickType_t wait)
{
    if(s_on_wait != NULL) s_on_wait();
    if(q == NULL || q->count == 0U)
    {
        g_fake_us += (int64_t)wait * 1000;
        if(s_stop_at_us >= 0 && g_fake_us >= s_stop_at_us) engine_request_stop_();
        return pdFALSE;
    }
    memcpy(item, q->buf + q->head * q->item, q->item);
    q->head = (q->head + 1U) % q->cap;
    q->count--;
    return pdTRUE;
}

void vQueueDelete(QueueHandle_t q)
{
    if(q == NULL) return;
    free(q->buf);
    free(q);
}

SemaphoreHandle_t xSemaphoreCreateMutex(void)
{
    return calloc(1, sizeof(struct lk_fake_mutex));
}

BaseType_t xSemaphoreTake(SemaphoreHandle_t s, TickType_t wait)
{
    if(s_lock_busy || s_lock_fail > 0)
    {
        if(s_lock_fail > 0) s_lock_fail--;
        g_fake_us += (int64_t)wait * 1000;
        return pdFALSE;
    }
    s->held++;
    return pdTRUE;
}

BaseType_t xSemaphoreGive(SemaphoreHandle_t s)
{
    s->held--;
    return pdTRUE;
}

void vSemaphoreDelete(SemaphoreHandle_t s)
{
    free(s);
}

static TaskFunction_t s_task_fn;
static void *s_task_arg;

BaseType_t xTaskCreate(TaskFunction_t fn, const char *name, uint32_t stack, void *arg, UBaseType_t prio,
                       TaskHandle_t *out)
{
    (void)name;
    (void)stack;
    (void)prio;
    s_task_fn = fn;
    s_task_arg = arg;
    if(out != NULL) *out = (TaskHandle_t)1;
    return pdPASS;
}

void vTaskDelete(TaskHandle_t t)
{
    (void)t;
}

void vTaskDelay(uint32_t ticks)
{
    g_fake_us += (int64_t)ticks * 1000;
}

/* ======================================================================== */
/* stdio as FATFS does it                                                   */
/* ======================================================================== */

/* FATFS reports position 0 for a freshly opened append stream and only moves
 * to the end on write; glibc's "a+" mode behaves the same way, so the log's
 * header check sees what it sees on the card. fsync() is counted and can be
 * made to fail like a pulled card, and writes can be made to fail. */
static int s_fsync_calls;
static int s_fsync_rc;
static uint32_t s_fsync_ms[32];   /* fake time of each fsync() */

static bool s_card_read_only;   /* the log opens, but every write fails (full or locked card) */

static FILE *lk_test_fopen_(const char *path, const char *mode)
{
    if(strcmp(mode, "a") == 0) return fopen(path, s_card_read_only ? "r" : "a+");
    return fopen(path, mode);
}

static int lk_test_fileno_(FILE *f)
{
    return f != NULL ? 3 : -1;
}

static int lk_test_fsync_(int fd)
{
    if(s_fsync_calls < 32) s_fsync_ms[s_fsync_calls] = fake_ms_();
    s_fsync_calls++;
    return fd >= 0 ? s_fsync_rc : -1;
}

#undef fopen
#undef fileno
#undef fsync
#define fopen(path, mode) lk_test_fopen_((path), (mode))
#define fileno(f) lk_test_fileno_(f)
#define fsync(fd) lk_test_fsync_(fd)

/* ======================================================================== */
/* Code under test                                                          */
/* ======================================================================== */

#include "../../applications/poom_lookout/src/poom_lookout.c"

static void engine_request_stop_(void)
{
    s_stop = true;
}

/* ======================================================================== */
/* Helpers                                                                  */
/* ======================================================================== */

static const uint8_t ADV_AXON_STRONG[] = {3, 0xff, 0x4d, 0x03, 3, 0x03, 0x81, 0xfc};
static const uint8_t ADV_AXON_MEDIUM[] = {3, 0xff, 0x4d, 0x03};
static uint8_t s_adv_axon_weak[18];
static uint8_t s_adv_findmy[31];
static uint8_t s_adv_pairing[31];
static const uint8_t ADV_EMPTY[] = {2, 0x01, 0x06};

static void adverts_init_(void)
{
    /* AXEOFF partial 128-bit UUID: weak Axon. */
    memset(s_adv_axon_weak, 0x11, sizeof(s_adv_axon_weak));
    s_adv_axon_weak[0] = 17;
    s_adv_axon_weak[1] = 0x07;
    s_adv_axon_weak[2 + 12] = 0x6b;
    s_adv_axon_weak[2 + 13] = 0xfe;
    /* Find My (medium AirTag) and an Apple pairing-size advert (weak). */
    memset(s_adv_findmy, 0, sizeof(s_adv_findmy));
    const uint8_t fm[] = {30, 0xff, 0x4c, 0x00, 0x12, 0x19};
    memcpy(s_adv_findmy, fm, sizeof(fm));
    memset(s_adv_pairing, 0, sizeof(s_adv_pairing));
    const uint8_t pp[] = {30, 0xff, 0x4c, 0x00, 0x07, 0x19};
    memcpy(s_adv_pairing, pp, sizeof(pp));
}

static void mac_(uint8_t out[6], uint8_t a, uint8_t b)
{
    const uint8_t m[6] = {0xC2, 0x10, 0x20, 0x30, a, b};
    memcpy(out, m, 6);
}

static void ble_(const uint8_t *adv, size_t n, uint8_t a, uint8_t b, int rssi)
{
    esp_ble_gap_cb_param_t p;
    memset(&p, 0, sizeof(p));
    p.scan_rst.search_evt = ESP_GAP_SEARCH_INQ_RES_EVT;
    mac_(p.scan_rst.bda, a, b);
    p.scan_rst.ble_addr_type = 1;
    p.scan_rst.rssi = rssi;
    memcpy(p.scan_rst.ble_adv, adv, n);
    p.scan_rst.adv_data_len = (uint8_t)n;
    lk_ble_cb_(&p);
}

static size_t beacon_(uint8_t *f, const uint8_t mac[6], const char *ssid)
{
    memset(f, 0, 64);
    f[0] = 0x80;
    memset(f + 4, 0xff, 6);
    memcpy(f + 10, mac, 6);
    memcpy(f + 16, mac, 6);
    size_t n = 36;
    const size_t l = strlen(ssid);
    f[n++] = 0;
    f[n++] = (uint8_t)l;
    memcpy(f + n, ssid, l);
    n += l;
    f[n++] = 3;
    f[n++] = 1;
    f[n++] = 6;
    return n;
}

static void wifi_(const uint8_t *frame, size_t n, uint8_t channel, int rssi)
{
    static uint8_t buf[sizeof(wifi_promiscuous_pkt_t) + 300];
    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
    memset(buf, 0, sizeof(buf));
    pkt->rx_ctrl.rssi = (int8_t)rssi;
    pkt->rx_ctrl.channel = channel;
    pkt->rx_ctrl.sig_len = (uint16_t)(n + 4U);
    memcpy(pkt->payload, frame, n);
    lk_wifi_cb_(pkt, WIFI_PKT_MGMT);
}

static void reset_fakes_(void)
{
    s_tl_n = 0;
    s_ble_on = false;
    s_wifi_on = false;
    s_promisc = false;
    s_overlaps = 0;
    s_ble_attempts = 0;
    s_wifi_attempts = 0;
    s_ble_start_rc = ESP_OK;
    s_wifi_init_rc = ESP_OK;
    s_cur_ch = 0;
    s_bad_channel = 0;
    s_sd_mount_rc = ESP_OK;
    s_sd_unmounts = 0;
    s_fsync_calls = 0;
    s_fsync_rc = 0;
    s_card_read_only = false;
    s_scan_type = -1;
    s_ble_cb = NULL;
    s_wifi_cb = NULL;
    s_gatt_target_cleared = false;
    s_bonding = true;
    s_on_wait = NULL;
    s_stop_at_us = -1;
    s_lock_fail = 0;
    s_lock_busy = false;
    s_task_fn = NULL;
    s_sd_mounted = false;
}

static lk_config_t cfg_(uint8_t radios, uint8_t min_conf, bool sd_log)
{
    lk_config_t c = {
        .category_mask = LK_CAT_MASK_ALL,
        .min_confidence = min_conf,
        .radios = radios,
        .wifi_5ghz = true,
        .ble_active = false,
        .sd_log = sd_log,
    };
    return c;
}

/* Run the engine task on the fake clock for `ms`, then it tears down its
 * radios. Running it again continues the same session (same table). */
static void run_for_(uint32_t ms)
{
    CHECK(s_task_fn != NULL);
    if(s_task_fn == NULL) return;
    s_stop = false;
    s_task_done = false;
    s_stop_at_us = g_fake_us + (int64_t)ms * 1000LL;
    s_task_fn(s_task_arg);
    s_stop_at_us = -1;
}

/* Stop: the task (already run to completion) is done, so this frees all. */
static void stop_(void)
{
    if(s_lk != NULL && !s_task_done) run_for_(1);
    CHECK(lk_engine_stop() == ESP_OK);
    CHECK(s_lk == NULL && s_queue == NULL && !lk_engine_running());
    CHECK(!s_ble_on && !s_wifi_on && !s_promisc);
}

static size_t count_lines_(const char *path, size_t *headers)
{
    FILE *f = fopen(path, "r");
    if(f == NULL) return 0;
    char line[512];
    size_t n = 0;
    *headers = 0;
    while(fgets(line, sizeof(line), f) != NULL)
    {
        if(strncmp(line, "uptime_ms,", 10) == 0) (*headers)++;
        else n++;
    }
    fclose(f);
    return n;
}

/* ======================================================================== */
/* Tests                                                                    */
/* ======================================================================== */

static void test_windows_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BOTH, LK_CONF_MEDIUM, false);
    const uint32_t t0 = fake_ms_();
    CHECK(lk_engine_start(&c) == ESP_OK);
    CHECK(lk_engine_start(&c) == ESP_ERR_INVALID_STATE);   /* one session at a time */
    run_for_(14000);
    CHECK(s_overlaps == 0);
    CHECK(s_scan_type == BLE_SCAN_TYPE_PASSIVE);
    CHECK(s_gatt_target_cleared && !s_bonding);            /* never connects */
    /* BLE first, Wi-Fi at ~6 s, BLE again at ~12 s; each radio down first. */
    int ble_on = 0, wifi_on = 0;
    uint32_t first_wifi = 0, second_ble = 0;
    for(size_t i = 0; i < s_tl_n; ++i)
    {
        if(s_tl[i].kind == EV_BLE_ON)
        {
            if(++ble_on == 2) second_ble = s_tl[i].ms - t0;
            CHECK(i == 0 || s_tl[i - 1].kind == EV_WIFI_OFF);
        }
        if(s_tl[i].kind == EV_WIFI_ON)
        {
            if(++wifi_on == 1) first_wifi = s_tl[i].ms - t0;
            CHECK(i > 0 && s_tl[i - 1].kind == EV_BLE_OFF);
        }
    }
    CHECK(s_tl_n > 0 && s_tl[0].kind == EV_BLE_ON);
    CHECK(ble_on == 2 && wifi_on == 1);
    CHECK(first_wifi >= 6000U && first_wifi <= 6200U);
    CHECK(second_ble >= 12000U && second_ble <= 12300U);
    /* Hops: at least 220 ms apart; the 5 GHz list is used. */
    uint32_t last_hop = 0;
    bool five = false;
    int hops = 0;
    for(size_t i = 0; i < s_tl_n; ++i)
    {
        if(s_tl[i].kind != EV_CHANNEL) continue;
        if(hops > 0 && s_tl[i - 1].kind == EV_CHANNEL) CHECK(s_tl[i].ms - last_hop >= LK_HOP_MS);
        last_hop = s_tl[i].ms;
        five = five || s_tl[i].arg >= 36U;
        hops++;
    }
    CHECK(hops >= 20 && hops <= 30);
    CHECK(five);
    lk_stats_t st;
    lk_engine_stats(&st);
    CHECK(st.ble_error == ESP_OK && st.wifi_error == ESP_OK);
    stop_();
    CHECK(lk_engine_start(&c) == ESP_OK);                  /* restartable after stop */
    stop_();

    /* 2.4 GHz only when 5 GHz is off. */
    reset_fakes_();
    c = cfg_(LK_RADIOS_WIFI, LK_CONF_MEDIUM, false);
    c.wifi_5ghz = false;
    CHECK(lk_engine_start(&c) == ESP_OK);
    run_for_(5000);
    bool only24 = true;
    for(size_t i = 0; i < s_tl_n; ++i)
        if(s_tl[i].kind == EV_CHANNEL) only24 = only24 && s_tl[i].arg >= 1U && s_tl[i].arg <= 13U;
    CHECK(only24);
    CHECK(s_tl_n > 0 && s_tl[0].kind == EV_WIFI_ON);
    stop_();
}

static void test_radio_failure_(void)
{
    reset_fakes_();
    s_ble_start_rc = ESP_FAIL;
    lk_config_t c = cfg_(LK_RADIOS_BOTH, LK_CONF_MEDIUM, false);
    const uint32_t t0 = fake_ms_();
    CHECK(lk_engine_start(&c) == ESP_OK);
    run_for_(13000);
    /* The failed BLE window goes to Wi-Fi right away instead of idling. */
    CHECK(s_tl_n > 0 && s_tl[0].kind == EV_WIFI_ON && s_tl[0].ms - t0 <= 200U);
    CHECK(s_ble_attempts >= 2 && s_ble_attempts <= 4);   /* retried, not hammered */
    lk_stats_t st;
    lk_engine_stats(&st);
    CHECK(st.ble_error == ESP_FAIL);
    stop_();
}

/* ---- Long uptimes: no timer may treat "0" or a value 2^31 ms away as due. */
static void check_alternation_(uint32_t t0, const char *what)
{
    int ble_on = 0, wifi_on = 0;
    uint32_t first_wifi = 0, second_ble = 0;
    for(size_t i = 0; i < s_tl_n; ++i)
    {
        if(s_tl[i].kind == EV_BLE_ON && ++ble_on == 2) second_ble = s_tl[i].ms - t0;
        if(s_tl[i].kind == EV_WIFI_ON && ++wifi_on == 1) first_wifi = s_tl[i].ms - t0;
    }
    const bool ok = s_tl_n > 0 && s_tl[0].kind == EV_BLE_ON && s_tl[0].ms - t0 <= 200U && ble_on == 2 &&
                    wifi_on == 1 && first_wifi >= 6000U && first_wifi <= 6200U && second_ble >= 12000U &&
                    second_ble <= 12300U && s_overlaps == 0;
    if(!ok) fprintf(stderr, "alternation failed: %s\n", what);
    CHECK(ok);
}

static void test_long_uptime_(void)
{
    const int64_t saved = g_fake_us;
    const int64_t starts[3] = {
        (1LL << 31) + 5000LL,   /* 24.9 days: signed "now - 0" is negative */
        (1LL << 31) - 3000LL,   /* crosses 2^31 during the run */
        (1LL << 32) - 3000LL,   /* crosses the 49.7-day wrap of the ms clock */
    };
    for(int k = 0; k < 3; ++k)
    {
        reset_fakes_();
        set_uptime_ms_(starts[k]);
        lk_config_t c = cfg_(LK_RADIOS_BOTH, LK_CONF_MEDIUM, false);
        const uint32_t t0 = fake_ms_();
        CHECK(lk_engine_start(&c) == ESP_OK);
        run_for_(14000);
        check_alternation_(t0, k == 0 ? "past 2^31" : k == 1 ? "across 2^31" : "across 2^32");
        stop_();
    }
    /* A failed radio still retries every 3 s, past 2^31 and across the wrap. */
    for(int k = 0; k < 2; ++k)
    {
        reset_fakes_();
        set_uptime_ms_(k == 0 ? (1LL << 31) + 5000LL : (1LL << 32) - 4000LL);
        s_ble_start_rc = ESP_FAIL;
        lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_MEDIUM, false);
        CHECK(lk_engine_start(&c) == ESP_OK);
        run_for_(10000);
        CHECK(s_ble_attempts >= 3 && s_ble_attempts <= 5);
        stop_();
    }
    g_fake_us = saved;
}

static void test_wifi_failure_(void)
{
    reset_fakes_();
    s_wifi_init_rc = ESP_FAIL;
    lk_config_t c = cfg_(LK_RADIOS_BOTH, LK_CONF_MEDIUM, false);
    const uint32_t t0 = fake_ms_();
    CHECK(lk_engine_start(&c) == ESP_OK);
    run_for_(20000);
    /* BLE keeps the air: back on right after each failed Wi-Fi attempt. */
    uint32_t ble_ms = 0;
    uint32_t on_at = 0;
    bool on = false;
    for(size_t i = 0; i < s_tl_n; ++i)
    {
        if(s_tl[i].kind == EV_BLE_ON) { on = true; on_at = s_tl[i].ms; }
        if(s_tl[i].kind == EV_BLE_OFF && on) { on = false; ble_ms += s_tl[i].ms - on_at; }
    }
    if(on) ble_ms += fake_ms_() - on_at;
    CHECK(ble_ms >= 19000U);
    CHECK(s_wifi_attempts >= 2 && s_wifi_attempts <= 4);
    CHECK(s_tl_n > 0 && s_tl[0].kind == EV_BLE_ON && s_tl[0].ms - t0 <= 200U);
    lk_stats_t st;
    lk_engine_stats(&st);
    CHECK(st.wifi_error == ESP_FAIL && st.ble_error == ESP_OK);
    stop_();
    /* Once Wi-Fi works again the error clears. */
    reset_fakes_();
    s_wifi_init_rc = ESP_FAIL;
    c = cfg_(LK_RADIOS_WIFI, LK_CONF_MEDIUM, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    run_for_(1000);
    lk_engine_stats(&st);
    CHECK(st.wifi_error == ESP_FAIL);
    s_wifi_init_rc = ESP_OK;
    run_for_(4000);
    lk_engine_stats(&st);
    CHECK(st.wifi_error == ESP_OK);
    stop_();
}

/* ---- Wi-Fi channel choice -------------------------------------------- */

static size_t beacon_ch_(uint8_t *f, const uint8_t mac[6], const char *ssid, uint8_t ds)
{
    const size_t n = beacon_(f, mac, ssid);
    f[n - 1] = ds;
    return n;
}

static void test_wifi_channels_(void)
{
    CHECK(lk_frame_channel_(0, 6) == 6U);
    CHECK(lk_frame_channel_(6, 5) == 6U);      /* heard next door: the AP is on 6 */
    CHECK(lk_frame_channel_(11, 6) == 6U);     /* too far apart to be leakage */
    CHECK(lk_frame_channel_(14, 13) == 13U);   /* not in the hop list */
    CHECK(lk_frame_channel_(200, 36) == 36U);  /* nonsense */
    CHECK(lk_frame_channel_(6, 36) == 36U);    /* 5 GHz: the tuned channel is right */

    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_WIFI, LK_CONF_MEDIUM, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_accept = true;
    const uint8_t target[6] = {0x00, 0xb4, 0x63, 1, 2, 3};   /* Ring OUI */
    CHECK(lk_engine_hunt_device(LK_TR_WIFI, target, 0) == ESP_OK);
    uint8_t f[128];
    wifi_(f, beacon_ch_(f, target, "Home", 6), 5, -50);
    lk_hunt_status_t hs;
    lk_engine_hunt_status(&hs);
    CHECK(hs.have_sample && hs.channel == 6U);
    wifi_(f, beacon_ch_(f, target, "Home", 200), 36, -50);
    lk_engine_hunt_status(&hs);
    CHECK(hs.channel == 36U);
    run_for_(500);
    lk_device_t d;
    CHECK(lk_engine_device(LK_TR_WIFI, target, &d) == 1 && d.channel == 6U);   /* the first frame's AP channel */
    CHECK(s_lk->cur_channel == 36U && s_cur_ch == 36U);   /* locked to the latest sample's channel */

    /* A channel the radio refuses is never reported as the current one. */
    s_bad_channel = 40;
    s_accept = true;
    g_fake_us += 400000;
    wifi_(f, beacon_ch_(f, target, "Home", 0), 40, -50);
    lk_engine_hunt_status(&hs);
    CHECK(hs.channel == 40U);
    run_for_(500);
    CHECK(s_lk->cur_channel == 36U && s_cur_ch == 36U);
    lk_engine_hunt_stop();
    s_accept = false;
    stop_();
}

/* ---- Type hunt over Wi-Fi: members on new channels are found -------- */

static const uint8_t HUNT_A[6] = {0x00, 0x25, 0xdf, 0xa0, 0, 1};   /* Axon OUI, channel 6 */
static const uint8_t HUNT_B[6] = {0x00, 0x25, 0xdf, 0xb0, 0, 2};   /* Axon OUI, channel 40 */
static int s_b_heard;

static void feed_members_(void)
{
    if(!s_wifi_on) return;
    uint8_t f[96];
    if(s_cur_ch == 6U) wifi_(f, beacon_ch_(f, HUNT_A, "a", 6), 6, -75);
    if(s_cur_ch == 40U)
    {
        wifi_(f, beacon_ch_(f, HUNT_B, "b", 0), 40, -40);
        s_b_heard++;
    }
}

static void test_type_hunt_channels_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_WIFI, LK_CONF_MEDIUM, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_accept = true;
    uint8_t f[96];
    wifi_(f, beacon_ch_(f, HUNT_A, "a", 6), 6, -75);   /* only A is known */
    run_for_(100);
    CHECK(lk_engine_hunt_category(LK_CAT_AXON) == ESP_OK);
    s_b_heard = 0;
    s_on_wait = feed_members_;
    run_for_(12000);
    s_on_wait = NULL;
    lk_hunt_status_t hs;
    lk_engine_hunt_status(&hs);
    /* B, 35 dB louder on channel 40, was found by a discovery hop and the
     * hunt moved to it; afterwards the hop list holds both channels. */
    CHECK(s_b_heard > 0);
    CHECK(hs.active && memcmp(hs.addr, HUNT_B, 6) == 0 && hs.channel == 40U);
    size_t on6 = 0, on40 = 0, other = 0;
    const uint32_t t_end = fake_ms_();
    for(size_t i = 0; i < s_tl_n; ++i)
    {
        if(s_tl[i].kind != EV_CHANNEL || t_end - s_tl[i].ms > 4000U) continue;
        if(s_tl[i].arg == 6U) on6++;
        else if(s_tl[i].arg == 40U) on40++;
        else other++;
    }
    CHECK(on40 > 0U && on6 > 0U && other > 0U && other < on6 + on40);
    lk_engine_hunt_stop();
    s_accept = false;
    stop_();
}

/* ---- Eviction order: priority first, then the longest silence -------- */

static void ingest_(lk_engine_t *e, uint8_t a, uint8_t b, uint8_t category, uint32_t at)
{
    lk_obs_t o;
    lk_device_t copy;
    memset(&o, 0, sizeof(o));
    mac_(o.addr, a, b);
    o.transport = LK_TR_BLE;
    o.category = category;
    o.confidence = LK_CONF_STRONG;
    o.rssi = -60;
    o.evidence = "test";
    (void)lk_ingest_(e, &o, at, &copy);
}

static void test_eviction_order_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_WEAK, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    lk_engine_t *e = s_lk;
    const uint32_t now = fake_ms_();
    /* One Flock camera silent for 5000 s, the rest fresh iBeacons. A weighted
     * score would drop the Flock camera; the documented order drops an
     * iBeacon (lowest priority), the one silent the longest. */
    ingest_(e, 8, 0, LK_CAT_FLOCK, now - 5000000U);
    for(int i = 1; e->device_count < LK_MAX_DEVICES; ++i)
        ingest_(e, (uint8_t)(8 + i / 200), (uint8_t)(i % 200), LK_CAT_IBEACON, now - 1000U + (uint32_t)i);
    ingest_(e, 0x30, 1, LK_CAT_AIRTAG, now);
    lk_device_t d;
    uint8_t a[6];
    mac_(a, 8, 0);
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == 1);          /* the Flock camera stays */
    mac_(a, 8, 1);
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == 0);          /* oldest iBeacon went */
    mac_(a, 0x30, 1);
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == 1);

    /* A full table of more important devices does not take a newcomer. */
    lk_engine_clear();
    for(int i = 0; e->device_count < LK_MAX_DEVICES; ++i)
        ingest_(e, (uint8_t)(0x40 + i / 200), (uint8_t)(i % 200), LK_CAT_FLOCK, now - 900000U);
    ingest_(e, 0x31, 1, LK_CAT_IBEACON, now);
    mac_(a, 0x31, 1);
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == 0 && e->device_count == LK_MAX_DEVICES);
    /* An equal-priority newcomer replaces the stalest one. */
    ingest_(e, 0x32, 1, LK_CAT_ALPR, now);                   /* ALPR and FLOCK share priority 100 */
    mac_(a, 0x32, 1);
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == 1);
    stop_();
}

/* ---- Remote ID serial kept over plain names --------------------------- */

static void test_remote_id_name_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_WEAK, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_accept = true;
    uint8_t rid[31] = {30, 0x16, 0xfa, 0xff, 0x0d, 0x01, 0x02, 0x12};
    memcpy(rid + 8, "SN-0042", 7);
    ble_(rid, sizeof(rid), 0x50, 1, -60);
    run_for_(100);
    s_accept = true;
    g_fake_us += 500000;
    const uint8_t named[] = {6, 0x09, 'P', 'l', 'a', 'i', 'n', 3, 0x03, 0xfa, 0xff};
    ble_(named, sizeof(named), 0x50, 1, -60);   /* FFFA without Remote ID: weak drone */
    run_for_(100);
    lk_device_t d;
    uint8_t a[6];
    mac_(a, 0x50, 1);
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == 1 && strcmp(d.name, "SN-0042") == 0 && d.remote_id);
    /* Remote ID without a Basic ID (location only) does not protect a name. */
    uint8_t loc[31] = {30, 0x16, 0xfa, 0xff, 0x0d, 0x01, 0x12};
    s_accept = true;
    ble_(loc, sizeof(loc), 0x51, 1, -60);
    run_for_(100);
    s_accept = true;
    g_fake_us += 500000;
    const uint8_t named2[] = {6, 0x09, 'D', 'r', 'o', 'n', 'e', 3, 0x03, 0xfa, 0xff};
    ble_(named2, sizeof(named2), 0x51, 1, -60);
    run_for_(100);
    mac_(a, 0x51, 1);
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == 1 && strcmp(d.name, "Drone") == 0 && !d.remote_id &&
          d.category == LK_CAT_DRONE && d.confidence == LK_CONF_STRONG);
    s_accept = false;
    stop_();
}

/* ---- A stop that times out is finished later ---------------------------- */

static void test_stop_timeout_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_MEDIUM, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    ingest_(s_lk, 0x70, 1, LK_CAT_AXON, fake_ms_());
    /* The task never gets to run here, so it cannot finish in time. */
    const uint32_t t0 = fake_ms_();
    CHECK(lk_engine_stop() == ESP_ERR_TIMEOUT);
    CHECK(fake_ms_() - t0 >= LK_STOP_WAIT_MS);
    CHECK(lk_engine_running() && s_lk != NULL);               /* nothing freed under the task */
    CHECK(lk_engine_start(&c) == ESP_ERR_INVALID_STATE);
    /* The task finishes later; the next start cleans up and starts anew. */
    run_for_(10);
    CHECK(s_task_done && s_lk != NULL && s_lk->device_count == 1U);
    CHECK(lk_engine_start(&c) == ESP_OK);
    CHECK(s_lk != NULL && s_lk->device_count == 0U && !s_task_done);
    stop_();
    /* Or the next stop does. */
    CHECK(lk_engine_start(&c) == ESP_OK);
    CHECK(lk_engine_stop() == ESP_ERR_TIMEOUT);
    run_for_(10);
    CHECK(lk_engine_stop() == ESP_OK && !lk_engine_running());
    CHECK(lk_engine_stop() == ESP_OK);                         /* nothing running: fine */
}

static void feed_grading_(void)
{
    static bool done;
    if(done || !s_ble_on) return;
    done = true;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 1, 1, -60);
    ble_(s_adv_findmy, sizeof(s_adv_findmy), 1, 2, -70);
    ble_(s_adv_pairing, sizeof(s_adv_pairing), 1, 3, -50);   /* weak: below MIN MEDIUM */
    ble_(ADV_EMPTY, sizeof(ADV_EMPTY), 1, 4, -40);           /* nothing */
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 1, 1, -58); /* repeat inside the dedupe window */
}

static void test_grading_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_MEDIUM, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_on_wait = feed_grading_;
    run_for_(1500);
    s_on_wait = NULL;
    uint16_t counts[LK_CAT_COUNT];
    uint32_t live = 0, total = 0;
    CHECK(lk_engine_counts(counts, &live, &total));
    CHECK(counts[LK_CAT_AXON] == 1U && counts[LK_CAT_AIRTAG] == 1U && total == 2U);
    CHECK((live & (1UL << LK_CAT_AXON)) != 0U);
    lk_event_t ev;
    int events = 0;
    while(lk_engine_pop_event(&ev)) events++;
    CHECK(events == 2);
    lk_device_t d;
    uint8_t a[6];
    mac_(a, 1, 1);
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == 1 && d.confidence == LK_CONF_STRONG && d.hits == 1U);
    mac_(a, 1, 3);
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == 0);           /* weak pairing advert never stored */
    s_lock_busy = true;
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == -1);          /* busy is not "gone" */
    CHECK(lk_engine_devices(LK_CAT_NONE, &d, 1) == -1);
    CHECK(!lk_engine_counts(counts, &live, &total));
    s_lock_busy = false;
    lk_stats_t st;
    lk_engine_stats(&st);
    CHECK(st.ble_adverts == 5U && st.devices == 2U);

    /* Lowering MIN MATCH while running: weak matches start counting. */
    c.min_confidence = LK_CONF_WEAK;
    lk_engine_set_config(&c);
    s_accept = true;
    ble_(s_adv_pairing, sizeof(s_adv_pairing), 1, 5, -50);
    s_accept = false;
    run_for_(200);
    CHECK(lk_engine_counts(counts, &live, &total) && counts[LK_CAT_AIRTAG] == 2U);
    stop_();
    CHECK(lk_engine_device(LK_TR_BLE, a, &d) == -1);          /* engine stopped */
}

static void test_category_hunt_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_MEDIUM, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_accept = true;
    CHECK(lk_engine_hunt_category(LK_CAT_AXON) == ESP_OK);
    lk_hunt_status_t hs;
    uint8_t a[6];

    /* A weak Axon match is below MIN MATCH: the hunt ignores it. */
    ble_(s_adv_axon_weak, sizeof(s_adv_axon_weak), 2, 1, -40);
    lk_engine_hunt_status(&hs);
    CHECK(hs.active && hs.by_category && !hs.have_sample);

    ble_(ADV_AXON_MEDIUM, sizeof(ADV_AXON_MEDIUM), 2, 2, -70);
    lk_engine_hunt_status(&hs);
    mac_(a, 2, 2);
    CHECK(hs.have_sample && hs.rssi == -70 && memcmp(hs.addr, a, 6) == 0);

    /* 3 dB louder is not enough to switch members ... */
    g_fake_us += 100000;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 2, 3, -67);
    lk_engine_hunt_status(&hs);
    CHECK(memcmp(hs.addr, a, 6) == 0 && hs.rssi == -70);
    /* ... 4 dB is. */
    g_fake_us += 100000;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 2, 3, -66);
    lk_engine_hunt_status(&hs);
    mac_(a, 2, 3);
    CHECK(memcmp(hs.addr, a, 6) == 0 && hs.rssi == -66);
    /* The locked member's own samples always count, weaker or not. */
    g_fake_us += 100000;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 2, 3, -75);
    lk_engine_hunt_status(&hs);
    CHECK(memcmp(hs.addr, a, 6) == 0 && hs.rssi == -75);
    /* A quiet lock (> 1.5 s) hands over to any member. */
    g_fake_us += 1600000;
    ble_(ADV_AXON_MEDIUM, sizeof(ADV_AXON_MEDIUM), 2, 2, -85);
    lk_engine_hunt_status(&hs);
    mac_(a, 2, 2);
    CHECK(memcmp(hs.addr, a, 6) == 0 && hs.rssi == -85 && hs.age_ms == 0U);
    /* Other categories never feed an Axon hunt. */
    const uint32_t samples = hs.samples;
    ble_(s_adv_findmy, sizeof(s_adv_findmy), 2, 9, -30);
    lk_engine_hunt_status(&hs);
    CHECK(hs.samples == samples);

    /* With MIN MATCH = WEAK the weak member qualifies. */
    c.min_confidence = LK_CONF_WEAK;
    lk_engine_set_config(&c);
    g_fake_us += 100000;
    ble_(s_adv_axon_weak, sizeof(s_adv_axon_weak), 2, 1, -40);
    lk_engine_hunt_status(&hs);
    mac_(a, 2, 1);
    CHECK(memcmp(hs.addr, a, 6) == 0 && hs.rssi == -40);

    lk_engine_hunt_stop();
    lk_engine_hunt_status(&hs);
    CHECK(!hs.active);
    s_accept = false;
    stop_();
}

/* A category hunt picks its radio from members graded like the list: a
 * louder member below MIN MATCH must not pull the hunt onto its radio. */
static void test_hunt_radio_choice_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BOTH, LK_CONF_MEDIUM, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_accept = true;
    uint8_t f[64];
    const uint8_t axon_wifi[6] = {0x00, 0x25, 0xdf, 1, 2, 3};   /* Axon OUI: medium */
    wifi_(f, beacon_(f, axon_wifi, "CAM"), 149, -40);
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 2, 3, -70);
    run_for_(50);
    uint16_t counts[LK_CAT_COUNT];
    uint32_t live = 0;
    uint32_t total = 0;
    CHECK(lk_engine_counts(counts, &live, &total) && counts[LK_CAT_AXON] == 2U);
    lk_hunt_status_t hs;
    CHECK(lk_engine_hunt_category(LK_CAT_AXON) == ESP_OK);
    lk_engine_hunt_status(&hs);
    CHECK(hs.active && hs.by_category && hs.transport == LK_TR_WIFI);   /* louder, graded */
    lk_engine_hunt_stop();

    c.min_confidence = LK_CONF_STRONG;
    lk_engine_set_config(&c);
    CHECK(lk_engine_counts(counts, &live, &total) && counts[LK_CAT_AXON] == 1U);
    CHECK(lk_engine_hunt_category(LK_CAT_AXON) == ESP_OK);
    lk_engine_hunt_status(&hs);
    CHECK(hs.active && hs.by_category && hs.transport == LK_TR_BLE);    /* Wi-Fi one no longer counts */
    lk_engine_hunt_stop();
    s_accept = false;
    stop_();
}

static void test_device_hunt_wifi_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BOTH, LK_CONF_MEDIUM, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    const uint8_t target[6] = {0x00, 0xb4, 0x63, 1, 2, 3};   /* Ring OUI */
    CHECK(lk_engine_hunt_device(LK_TR_WIFI, target, 149) == ESP_OK);
    run_for_(14000);
    /* Wi-Fi only, locked to 149 until the hunt has been quiet for 12 s, then a sweep. */
    bool ble = false;
    bool locked = true;
    bool swept = false;
    const uint32_t t_start = s_tl_n > 0 ? s_tl[0].ms : 0;
    for(size_t i = 0; i < s_tl_n; ++i)
    {
        ble = ble || s_tl[i].kind == EV_BLE_ON;
        if(s_tl[i].kind != EV_CHANNEL) continue;
        if(s_tl[i].ms - t_start < LK_HUNT_SWEEP_MS) locked = locked && s_tl[i].arg == 149U;
        else swept = swept || s_tl[i].arg != 149U;
    }
    CHECK(!ble && locked && swept);
    stop_();

    /* Samples from the target keep the lock and update the channel. */
    reset_fakes_();
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_accept = true;
    CHECK(lk_engine_hunt_device(LK_TR_WIFI, target, 149) == ESP_OK);
    uint8_t f[128];
    const size_t n = beacon_(f, target, "HomeNet");
    wifi_(f, n, 36, -48);
    lk_hunt_status_t hs;
    lk_engine_hunt_status(&hs);
    CHECK(hs.have_sample && hs.rssi == -48 && hs.channel == 36U);
    const uint8_t other[6] = {0x00, 0xb4, 0x63, 9, 9, 9};
    const size_t n2 = beacon_(f, other, "Other");
    wifi_(f, n2, 36, -20);
    lk_engine_hunt_status(&hs);
    CHECK(hs.rssi == -48);                                     /* other devices ignored */
    s_accept = false;
    stop_();
}

static void test_listing_and_eviction_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_WEAK, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    lk_engine_t *e = s_lk;
    lk_obs_t o;
    lk_device_t copy;
    /* 50 stale strong-signal AirTags, then 10 live weak-signal ones. */
    const uint32_t t0 = fake_ms_();
    for(int i = 0; i < 50; ++i)
    {
        memset(&o, 0, sizeof(o));
        mac_(o.addr, 3, (uint8_t)i);
        o.transport = LK_TR_BLE;
        o.category = LK_CAT_AIRTAG;
        o.confidence = LK_CONF_MEDIUM;
        o.rssi = -40;
        o.evidence = "test";
        (void)lk_ingest_(e, &o, t0, &copy);
    }
    g_fake_us += 60LL * 1000000LL;
    const uint32_t t1 = fake_ms_();
    for(int i = 50; i < 60; ++i)
    {
        memset(&o, 0, sizeof(o));
        mac_(o.addr, 3, (uint8_t)i);
        o.transport = LK_TR_BLE;
        o.category = LK_CAT_AIRTAG;
        o.confidence = LK_CONF_MEDIUM;
        o.rssi = -90;
        o.evidence = "test";
        (void)lk_ingest_(e, &o, t1, &copy);
    }
    static lk_device_t out[48];
    const int n = lk_engine_devices(LK_CAT_AIRTAG, out, 48);
    CHECK(n == 48);
    int live = 0;
    for(int i = 0; i < n; ++i) live += (fake_ms_() - out[i].last_ms) <= LK_LIVE_MS;
    CHECK(live == 10);
    for(int i = 0; i < 10 && i < n; ++i) CHECK((fake_ms_() - out[i].last_ms) <= LK_LIVE_MS);   /* live first */
    for(int i = 1; i < n; ++i) CHECK(lk_device_cmp_(&out[i - 1], &out[i]) <= 0);

    /* Full table: a new high-priority device evicts the least useful one. */
    for(int i = 60; e->device_count < LK_MAX_DEVICES; ++i)
    {
        memset(&o, 0, sizeof(o));
        mac_(o.addr, (uint8_t)(4 + i / 256), (uint8_t)i);
        o.transport = LK_TR_BLE;
        o.category = LK_CAT_IBEACON;
        o.confidence = LK_CONF_STRONG;
        o.rssi = -70;
        o.evidence = "test";
        (void)lk_ingest_(e, &o, fake_ms_(), &copy);
    }
    CHECK(e->device_count == LK_MAX_DEVICES);
    memset(&o, 0, sizeof(o));
    mac_(o.addr, 9, 9);
    o.transport = LK_TR_BLE;
    o.category = LK_CAT_FLOCK;
    o.confidence = LK_CONF_STRONG;
    o.rssi = -60;
    o.evidence = "test";
    CHECK(lk_ingest_(e, &o, fake_ms_(), &copy));
    CHECK(e->device_count == LK_MAX_DEVICES);
    lk_device_t d;
    CHECK(lk_engine_device(LK_TR_BLE, o.addr, &d) == 1);
    /* Lowest priority goes first (iBeacon), the oldest of those: the first
     * one added. All 60 AirTags (higher priority) stay. */
    int airtags = 0;
    int beacons = 0;
    for(size_t i = 0; i < e->device_count; ++i)
    {
        airtags += e->devices[i].category == LK_CAT_AIRTAG;
        beacons += e->devices[i].category == LK_CAT_IBEACON;
    }
    CHECK(airtags == 60 && beacons == (int)LK_MAX_DEVICES - 61);
    uint8_t first_beacon[6];
    mac_(first_beacon, 4, 60);
    CHECK(lk_engine_device(LK_TR_BLE, first_beacon, &d) == 0);

    /* A weaker packet never downgrades a stronger classification. */
    o.category = LK_CAT_IBEACON;
    o.confidence = LK_CONF_WEAK;
    CHECK(!lk_ingest_(e, &o, fake_ms_(), &copy));
    CHECK(lk_engine_device(LK_TR_BLE, o.addr, &d) == 1 && d.category == LK_CAT_FLOCK && d.hits == 2U);
    stop_();
}

static void feed_burst_(void)
{
    static int round;
    if(!s_ble_on || round >= 1) return;
    round++;
    for(uint8_t i = 0; i < 12; ++i) ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 5, i, -60 - i);
    /* SD watch-list match on an otherwise plain device. */
    esp_ble_gap_cb_param_t p;
    memset(&p, 0, sizeof(p));
    const uint8_t mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    memcpy(p.scan_rst.bda, mac, 6);
    p.scan_rst.rssi = -50;
    memcpy(p.scan_rst.ble_adv, ADV_EMPTY, sizeof(ADV_EMPTY));
    p.scan_rst.adv_data_len = sizeof(ADV_EMPTY);
    lk_ble_cb_(&p);
}

static void feed_one_(void)
{
    static bool done;
    if(done || !s_ble_on) return;
    done = true;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 6, 1, -61);
}

static void test_sd_(void)
{
    char dir[256];
    char rules[256];
    char log[256];
    (void)lk_test_mkdir_(SD_CARD_PATH);
    snprintf(dir, sizeof(dir), "%s%s", SD_CARD_PATH, LK_SD_DIR);
    (void)lk_test_mkdir_(dir);
    snprintf(rules, sizeof(rules), "%s%s", SD_CARD_PATH, LK_SD_RULES_FILE);
    snprintf(log, sizeof(log), "%s%s", SD_CARD_PATH, LK_SD_LOG_FILE);
    (void)remove(log);
    FILE *f = fopen(rules, "w");
    CHECK(f != NULL);
    if(f == NULL) return;
    fputs("# test list\nkind,value,category,label\r\nmac,AA:BB:CC:DD:EE:FF,WATCH,My tag\n", f);
    char edge[200];
    snprintf(edge, sizeof(edge), "%-127s", "mac,AA:BB:CC:DD:EE:01,WATCH,Edge");   /* exactly 127 characters */
    fprintf(f, "%s\r\n", edge);
    snprintf(edge, sizeof(edge), "#%-127s", " comment");                         /* 128: too long */
    fprintf(f, "%s\n", edge);
    fputs("bogus line\n", f);
    fclose(f);

    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_MEDIUM, true);
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_on_wait = feed_burst_;
    run_for_(2000);
    s_on_wait = NULL;
    lk_stats_t st;
    lk_engine_stats(&st);
    CHECK(st.rules_file_found && st.rules_loaded == 2U && st.rules_bad_line == 5);
    CHECK(st.devices == 13U && !st.log_failed);
    uint16_t counts[LK_CAT_COUNT];
    uint32_t live = 0, total = 0;
    CHECK(lk_engine_counts(counts, &live, &total) && counts[LK_CAT_WATCH] == 1U && counts[LK_CAT_AXON] == 12U);
    stop_();
    CHECK(s_sd_unmounts >= 1 && !s_sd_mounted);
    size_t headers = 0;
    CHECK(count_lines_(log, &headers) == 13U && headers == 1U);   /* every new device logged */

    /* Second session appends; the header is not repeated. */
    reset_fakes_();
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_on_wait = feed_one_;
    run_for_(1000);
    s_on_wait = NULL;
    stop_();
    CHECK(count_lines_(log, &headers) == 14U && headers == 1U);

    /* SD LOG off: nothing written. */
    reset_fakes_();
    c.sd_log = false;
    CHECK(lk_engine_start(&c) == ESP_OK);
    run_for_(500);
    stop_();
    CHECK(count_lines_(log, &headers) == 14U);
    (void)remove(rules);
}

/* ---- SD log: commits, formulas, type changes, failures ----------------- */

static char s_log_path[256];
static uint8_t s_feed_next;
static uint8_t s_feed_limit;
static uint32_t s_feed_every_ms;
static uint32_t s_feed_last_ms;

static void sd_paths_(void)
{
    char dir[256];
    (void)lk_test_mkdir_(SD_CARD_PATH);
    snprintf(dir, sizeof(dir), "%s%s", SD_CARD_PATH, LK_SD_DIR);
    (void)lk_test_mkdir_(dir);
    snprintf(s_log_path, sizeof(s_log_path), "%s%s", SD_CARD_PATH, LK_SD_LOG_FILE);
}

static void read_log_(char *buf, size_t cap)
{
    buf[0] = '\0';
    FILE *f = fopen(s_log_path, "rb");
    if(f == NULL) return;
    const size_t n = fread(buf, 1, cap - 1U, f);
    fclose(f);
    buf[n] = '\0';
}

/* One new Axon device every s_feed_every_ms while BLE is on. */
static void feed_periodic_(void)
{
    if(!s_ble_on || s_feed_next >= s_feed_limit) return;
    const uint32_t now = fake_ms_();
    if(s_feed_next > 0U && (uint32_t)(now - s_feed_last_ms) < s_feed_every_ms) return;
    s_feed_last_ms = now;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 0x60, s_feed_next++, -60);
}

static void test_sd_log_(void)
{
    static char text[8192];
    size_t headers = 0;
    char rules[256];
    sd_paths_();
    snprintf(rules, sizeof(rules), "%s%s", SD_CARD_PATH, LK_SD_RULES_FILE);
    (void)remove(rules);
    (void)remove(s_log_path);

    /* Rows are committed about a second after they are written, not once
     * per row: 30 new devices over 3 s cost a few fsyncs, 1 s apart. */
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_MEDIUM, true);
    CHECK(lk_engine_start(&c) == ESP_OK);
    const uint32_t t0 = fake_ms_();
    s_feed_next = 0;
    s_feed_limit = 30;
    s_feed_every_ms = 100;
    s_on_wait = feed_periodic_;
    run_for_(3500);
    s_on_wait = NULL;
    CHECK(s_feed_next == 30U);
    CHECK(s_fsync_calls >= 2 && s_fsync_calls <= 4);
    CHECK(s_fsync_calls > 0 && s_fsync_ms[0] - t0 >= LK_LOG_SYNC_MS && s_fsync_ms[0] - t0 <= LK_LOG_SYNC_MS + 400U);
    for(int i = 1; i < s_fsync_calls && i < 32; ++i) CHECK(s_fsync_ms[i] - s_fsync_ms[i - 1] >= LK_LOG_SYNC_MS);
    stop_();
    CHECK(count_lines_(s_log_path, &headers) == 30U && headers == 1U);

    /* One device, then quiet: exactly one commit, about a second later. */
    reset_fakes_();
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_feed_next = 0;
    s_feed_limit = 1;
    s_on_wait = feed_periodic_;
    run_for_(3000);
    s_on_wait = NULL;
    CHECK(s_fsync_calls == 1);
    stop_();
    CHECK(count_lines_(s_log_path, &headers) == 31U && headers == 1U);   /* appended, header once */

    /* Names come from the air: a spreadsheet formula is defused and quotes
     * are doubled. A device that changes type gets a second row. */
    (void)remove(s_log_path);
    reset_fakes_();
    c.min_confidence = LK_CONF_WEAK;
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_accept = true;
    const uint8_t formula[] = {3, 0xff, 0x4d, 0x03, 3, 0x03, 0x81, 0xfc, 7, 0x09, '=', 'c', 'm', 'd', '(', ')'};
    ble_(formula, sizeof(formula), 0x61, 1, -60);
    const uint8_t quoted[] = {3, 0xff, 0x4d, 0x03, 3, 0x03, 0x81, 0xfc, 9, 0x09, 's', 'a', 'y', ' ', '"', 'h', 'i', '"'};
    ble_(quoted, sizeof(quoted), 0x61, 2, -60);
    ble_(s_adv_pairing, sizeof(s_adv_pairing), 0x61, 3, -50);   /* a weak AirTag ... */
    run_for_(200);
    s_accept = true;
    g_fake_us += 500000;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 0x61, 3, -50);   /* ... turns out to be an Axon */
    run_for_(200);
    stop_();
    read_log_(text, sizeof(text));
    const char *header = "uptime_ms,session_ms,radio,address,category,confidence,rssi,channel,name,evidence\n";
    CHECK(strncmp(text, header, strlen(header)) == 0);
    CHECK(strstr(text, ",\"'=cmd()\",\"") != NULL);
    CHECK(strstr(text, ",\"=cmd()") == NULL);
    CHECK(strstr(text, ",\"say \"\"hi\"\"\",\"") != NULL);
    CHECK(strstr(text, ",C2:10:20:30:61:03,AIRTAG,weak,") != NULL);
    CHECK(strstr(text, ",C2:10:20:30:61:03,AXON,strong,") != NULL);
    CHECK(count_lines_(s_log_path, &headers) == 4U && headers == 1U);

    /* A card that will not mount stops the log, not the scan. */
    reset_fakes_();
    s_sd_mount_rc = ESP_FAIL;
    c = cfg_(LK_RADIOS_BLE, LK_CONF_MEDIUM, true);
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_accept = true;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 0x62, 1, -60);
    run_for_(200);
    lk_stats_t st;
    lk_engine_stats(&st);
    CHECK(st.log_failed && st.devices == 1U && !st.rules_file_found);
    stop_();
    CHECK(s_sd_unmounts == 0);

    /* A failed commit (card pulled) ends the log for the rest of the
     * session; the scan goes on. */
    (void)remove(s_log_path);
    reset_fakes_();
    s_fsync_rc = -1;
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_accept = true;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 0x63, 1, -60);
    run_for_(1500);
    lk_engine_stats(&st);
    CHECK(st.log_failed && s_fsync_calls == 1);
    s_accept = true;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 0x63, 2, -60);
    run_for_(1500);
    lk_engine_stats(&st);
    CHECK(st.log_failed && st.devices == 2U && s_fsync_calls == 1 && s_lk->log == NULL);
    stop_();
    CHECK(count_lines_(s_log_path, &headers) == 1U && headers == 1U);

    /* A write that fails (full or locked card) ends the log too. */
    FILE *f = fopen(s_log_path, "w");
    CHECK(f != NULL);
    if(f != NULL) fclose(f);
    reset_fakes_();
    s_card_read_only = true;
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_accept = true;
    ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 0x64, 1, -60);
    run_for_(200);
    lk_engine_stats(&st);
    CHECK(st.log_failed && st.devices == 1U && s_lk->log == NULL);
    stop_();
    (void)remove(s_log_path);
}

/* Watch-list edge cases: byte-order mark, lines too long for the buffer,
 * no line ending at the end, and the 16 KB file limit. */
static void test_rules_edge_(void)
{
    char rules[256];
    char line[300];
    sd_paths_();
    snprintf(rules, sizeof(rules), "%s%s", SD_CARD_PATH, LK_SD_RULES_FILE);
    FILE *f = fopen(rules, "wb");
    CHECK(f != NULL);
    if(f == NULL) return;
    fputs("\xEF\xBB\xBF", f);   /* Excel's "CSV UTF-8" mark: not part of the first line */
    snprintf(line, sizeof(line), "%-127s", "mac,AA:BB:CC:DD:EE:02,WATCH,Bom");
    fprintf(f, "%s\r\n", line);
    /* Too long: skipped whole, so its tail (a valid rule on its own) is not
     * read as a line of its own, and the next line still loads. */
    memset(line, 'y', 130);
    snprintf(line + 130, sizeof(line) - 130U, "mac,AA:BB:CC:DD:EE:09,WATCH,Tail");
    fprintf(f, "%s\n", line);
    fputs("mac,AA:BB:CC:DD:EE:03,WATCH,After\n", f);
    snprintf(line, sizeof(line), "%-129s", "mac,AA:BB:CC:DD:EE:04,WATCH,Long");   /* one past the buffer */
    fprintf(f, "%s\r\n", line);
    fputs("mac,AA:BB:CC:DD:EE:05,WATCH,Last", f);   /* no line ending */
    fclose(f);
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_MEDIUM, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    run_for_(100);
    lk_stats_t st;
    lk_engine_stats(&st);
    CHECK(st.rules_file_found && st.rules_loaded == 3U && st.rules_bad_line == 2);
    stop_();

    /* Reading stops at 16 KB: a rule after that is not loaded. */
    f = fopen(rules, "wb");
    CHECK(f != NULL);
    if(f == NULL) return;
    fputs("mac,AA:BB:CC:DD:EE:06,WATCH,First\n", f);
    memset(line, '#', 99);
    line[99] = '\0';
    for(int i = 0; i < 170; ++i) fprintf(f, "%s\n", line);   /* 17000 bytes of comments */
    fputs("mac,AA:BB:CC:DD:EE:07,WATCH,Too late\n", f);
    fclose(f);
    reset_fakes_();
    CHECK(lk_engine_start(&c) == ESP_OK);
    run_for_(100);
    lk_engine_stats(&st);
    CHECK(st.rules_file_found && st.rules_loaded == 1U && st.rules_bad_line == 0);
    stop_();
    (void)remove(rules);
}

/* The watch list shipped in sd_card_resources/ loads cleanly, both as
 * shipped (examples commented out) and with every example switched on. */
static void test_sample_targets_(void)
{
    char src[1024];
    const char *self = __FILE__;
    const char *cut = strstr(self, "tests/host/");
    if(cut == NULL) cut = strstr(self, "tests\\host\\");
    const int prefix = cut != NULL ? (int)(cut - self) : 0;
    snprintf(src, sizeof(src), "%.*ssd_card_resources/lookout/targets.csv", prefix, self);
    FILE *in = fopen(src, "rb");
    CHECK(in != NULL);
    if(in == NULL) return;
    static char text[8192];
    const size_t n = fread(text, 1, sizeof(text) - 1U, in);
    fclose(in);
    text[n] = '\0';
    CHECK(n > 100U && n < sizeof(text) - 1U);
    char dir[256];
    char rules[256];
    (void)lk_test_mkdir_(SD_CARD_PATH);
    snprintf(dir, sizeof(dir), "%s%s", SD_CARD_PATH, LK_SD_DIR);
    (void)lk_test_mkdir_(dir);
    snprintf(rules, sizeof(rules), "%s%s", SD_CARD_PATH, LK_SD_RULES_FILE);
    for(int pass = 0; pass < 2; ++pass)
    {
        FILE *out = fopen(rules, "wb");
        CHECK(out != NULL);
        if(out == NULL) return;
        if(pass == 0) fputs(text, out);
        else
        {
            /* Uncomment the example rules ("# kind,..." lines after the header row). */
            bool after_header = false;
            for(char *line = strtok(text, "\n"); line != NULL; line = strtok(NULL, "\n"))
            {
                if(after_header && strncmp(line, "# ", 2) == 0 && strchr(line, ',') != NULL) line += 2;
                if(strncmp(line, "kind,", 5) == 0) after_header = true;
                fprintf(out, "%s\n", line);
            }
        }
        fclose(out);
        reset_fakes_();
        lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_MEDIUM, false);
        CHECK(lk_engine_start(&c) == ESP_OK);
        run_for_(100);
        lk_stats_t st;
        lk_engine_stats(&st);
        CHECK(st.rules_file_found && st.rules_bad_line == 0);
        CHECK(st.rules_loaded == (pass == 0 ? 0U : 6U));
        stop_();
    }
    (void)remove(rules);
}

static void feed_flood_(void)
{
    static int round;
    if(!s_ble_on || round >= 1) return;
    round++;
    /* 40 observations at once: more than one drain pass takes. */
    for(uint8_t i = 0; i < 40; ++i) ble_(ADV_AXON_STRONG, sizeof(ADV_AXON_STRONG), 7, i, -70);
    s_lock_fail = 1;   /* the first pass cannot take the table lock */
}

static void test_drain_(void)
{
    reset_fakes_();
    lk_config_t c = cfg_(LK_RADIOS_BLE, LK_CONF_MEDIUM, false);
    CHECK(lk_engine_start(&c) == ESP_OK);
    s_on_wait = feed_flood_;
    run_for_(3000);
    s_on_wait = NULL;
    lk_stats_t st;
    lk_engine_stats(&st);
    CHECK(st.devices == 40U && st.dropped == 0U);   /* nothing lost to the lock timeout or the pass limit */
    stop_();
}

int main(void)
{
    adverts_init_();
    /* Sanity: the adverts mean what the tests assume. */
    lk_result_t r;
    const uint8_t m[6] = {0xC2, 1, 2, 3, 4, 5};
    (void)lk_classify_ble(s_adv_pairing, sizeof(s_adv_pairing), NULL, 0, m, 1, &r);
    CHECK(r.match.category == LK_CAT_AIRTAG && r.match.confidence == LK_CONF_WEAK);
    (void)lk_classify_ble(s_adv_axon_weak, sizeof(s_adv_axon_weak), NULL, 0, m, 1, &r);
    CHECK(r.match.category == LK_CAT_AXON && r.match.confidence == LK_CONF_WEAK);
    (void)lk_classify_ble(ADV_AXON_MEDIUM, sizeof(ADV_AXON_MEDIUM), NULL, 0, m, 1, &r);
    CHECK(r.match.category == LK_CAT_AXON && r.match.confidence == LK_CONF_MEDIUM);

    test_windows_();
    test_radio_failure_();
    test_long_uptime_();
    test_wifi_failure_();
    test_wifi_channels_();
    test_type_hunt_channels_();
    test_grading_();
    test_category_hunt_();
    test_hunt_radio_choice_();
    test_device_hunt_wifi_();
    test_listing_and_eviction_();
    test_eviction_order_();
    test_remote_id_name_();
    test_stop_timeout_();
    test_sd_();
    test_sd_log_();
    test_rules_edge_();
    test_sample_targets_();
    test_drain_();
    printf("LOOKOUT engine host test: %d checks, %d failures\n", s_checks, s_failures);
    return s_failures == 0 ? 0 : 1;
}
