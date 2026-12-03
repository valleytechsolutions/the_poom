// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM
//
// Host test for BEAST > THREAT DETECT (applications/poom_app_pack/src/
// menu_lookout.c). It links the real POOM display code (poom_arduboy_display
// .cpp + font) and the real LOOKOUT classifier, fakes the radio engine and
// FreeRTOS, then:
//   - checks preferences, rows, per-type alerts, fox hunt math, input,
//     footers/headers fitting the 128x64 screen and the app lifecycle;
//   - drives the real UI task with a key script on a fake clock (toasts clear
//     on still screens, TARGETS and SETTINGS by key, the alert task's buzzer
//     level is restored on exit, a stop request waits for the radio engine);
//   - keeps every timer working past 2^31 ms of uptime and across the wrap;
//   - shows radio and SD log errors, a bad watch-list line, and a radio
//     engine that does not stop in time ("RADIO BUSY");
//   - writes every screen's framebuffer to <out_dir>/<screen>.bin (1024-byte
//     SSD1306 page layout) for tests/host/lookout_ui/render_screens.py.
//
// Build and run: tests/host/run_lookout_tests.ps1 (Windows / PowerShell) or
// tests/host/run_lookout_tests.sh. Pass an output folder to get the screens.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "poom_lookout.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "nvs.h"
#include "poom_sbus.h"
#include "ws2812.h"

int64_t g_fake_us = 100LL * 1000000LL;  /* 100 s of uptime */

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

/* ======================================================================== */
/* FreeRTOS fakes                                                           */
/* ======================================================================== */

struct lk_fake_queue
{
    size_t item;
    size_t cap;
    size_t head;
    size_t count;
    uint8_t *buf;
};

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

/* Test hook, run before every receive (key scripts, the alert task budget). */
static void (*s_on_receive)(QueueHandle_t q, TickType_t wait);

BaseType_t xQueueReceive(QueueHandle_t q, void *item, TickType_t wait)
{
    if(s_on_receive != NULL) s_on_receive(q, wait);
    if(q == NULL || q->count == 0U)
    {
        g_fake_us += (int64_t)wait * 1000;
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

static int s_tasks_created;
static TaskFunction_t s_ui_fn;
static void *s_ui_arg;
static TaskFunction_t s_fx_fn;
static bool s_fail_task_create;

BaseType_t xTaskCreate(TaskFunction_t fn, const char *name, uint32_t stack, void *arg, UBaseType_t prio,
                       TaskHandle_t *out)
{
    (void)stack;
    (void)prio;
    if(s_fail_task_create) return pdFALSE;
    s_tasks_created++;
    if(strcmp(name, "lookout_ui") == 0)
    {
        s_ui_fn = fn;
        s_ui_arg = arg;
    }
    if(strcmp(name, "lookout_fx") == 0) s_fx_fn = fn;
    if(out != NULL) *out = (TaskHandle_t)1;
    return pdPASS;
}

void vTaskDelete(TaskHandle_t t)
{
    (void)t;
}

/* ======================================================================== */
/* NVS / sbus / LEDs / buzzer / BLE fakes                                   */
/* ======================================================================== */

static uint8_t s_nvs_blob[64];
static size_t s_nvs_len;
static int s_nvs_writes;

esp_err_t nvs_open(const char *ns, nvs_open_mode_t mode, nvs_handle_t *out)
{
    (void)mode;
    if(strcmp(ns, "lookout") != 0) return ESP_FAIL;
    *out = 7U;
    return ESP_OK;
}

esp_err_t nvs_get_blob(nvs_handle_t h, const char *key, void *out, size_t *len)
{
    (void)h;
    if(strcmp(key, "prefs") != 0 || s_nvs_len == 0U) return ESP_ERR_NVS_NOT_FOUND;
    if(*len < s_nvs_len) return ESP_FAIL;
    memcpy(out, s_nvs_blob, s_nvs_len);
    *len = s_nvs_len;
    return ESP_OK;
}

esp_err_t nvs_set_blob(nvs_handle_t h, const char *key, const void *val, size_t len)
{
    (void)h;
    (void)key;
    if(len > sizeof(s_nvs_blob)) return ESP_FAIL;
    memcpy(s_nvs_blob, val, len);
    s_nvs_len = len;
    s_nvs_writes++;
    return ESP_OK;
}

esp_err_t nvs_commit(nvs_handle_t h)
{
    (void)h;
    return ESP_OK;
}

void nvs_close(nvs_handle_t h)
{
    (void)h;
}

static poom_sbus_handler_t s_sub_cb;
static void *s_sub_user;
static int s_resume_count;
static int s_unsubscribes;

bool poom_sbus_subscribe_cb(const char *topic, poom_sbus_handler_t cb, void *user)
{
    if(strcmp(topic, "input/button") != 0) return false;
    s_sub_cb = cb;
    s_sub_user = user;
    return true;
}

bool poom_sbus_unsubscribe_cb(const char *topic, poom_sbus_handler_t cb, void *user)
{
    if(strcmp(topic, "input/button") != 0 || cb != s_sub_cb || user != s_sub_user) return false;
    s_sub_cb = NULL;
    s_unsubscribes++;
    return true;
}

bool poom_sbus_publish(const char *topic, const void *data, size_t len, TickType_t to)
{
    (void)data;
    (void)len;
    (void)to;
    if(strcmp(topic, "poom/menu/resume") == 0) s_resume_count++;
    return true;
}

static bool s_strip_inited;
static int s_strip_shows;
static uint8_t s_strip_brightness;

esp_err_t ws2812_init(ws2812_strip_t *s, int gpio_num, int led_count, bool is_rgbw, int resolution_hz)
{
    (void)gpio_num;
    (void)is_rgbw;
    (void)resolution_hz;
    memset(s, 0, sizeof(*s));
    s->led_count = led_count;
    s_strip_inited = true;
    return ESP_OK;
}

void ws2812_deinit(ws2812_strip_t *s)
{
    (void)s;
    s_strip_inited = false;
}

void ws2812_set_pixel(ws2812_strip_t *s, int idx, uint8_t r, uint8_t g, uint8_t b, uint8_t w)
{
    (void)w;
    if(idx >= 0 && idx < 16)
    {
        s->px[idx][0] = r;
        s->px[idx][1] = g;
        s->px[idx][2] = b;
    }
}

void ws2812_clear(ws2812_strip_t *s)
{
    memset(s->px, 0, sizeof(s->px));
}

void ws2812_set_brightness(ws2812_strip_t *s, uint8_t brightness)
{
    s->brightness = brightness;
    s_strip_brightness = brightness;
}

esp_err_t ws2812_show(ws2812_strip_t *s)
{
    (void)s;
    s_strip_shows++;
    return ESP_OK;
}

static int s_tones;
static uint32_t s_volume = 100U;
void buzzer_init(uint8_t pin)
{
    (void)pin;
}
void buzzer_tone(uint32_t hz, uint32_t ms)
{
    if(hz != 0U && ms != 0U) s_tones++;
    g_fake_us += (int64_t)ms * 1000;
}
void buzzer_set_volume(uint8_t pct)
{
    s_volume = pct;
}

static bool s_rainbow_running = true;
static int s_rainbow_restarts;
void poom_led_rainbow_init(void) {}
bool poom_led_rainbow_start(void)
{
    s_rainbow_running = true;
    s_rainbow_restarts++;
    return true;
}
void poom_led_rainbow_stop(void) {}
bool poom_led_rainbow_deinit(void)
{
    const bool was = s_rainbow_running;
    s_rainbow_running = false;
    return was;
}

static int s_ble_stops;
static bool s_gatt_target_cleared;
void poom_ble_spam_app_stop(void) { s_ble_stops++; }
void poom_ble_tracker_stop(void) { s_ble_stops++; }
esp_err_t poom_ble_detector_stop(void) { s_ble_stops++; return ESP_OK; }
esp_err_t poom_ble_scan_stop(void) { s_ble_stops++; return ESP_OK; }
esp_err_t poom_ble_gatt_client_stop(void) { s_ble_stops++; return ESP_OK; }
void poom_ble_gatt_client_set_remote_bda(const uint8_t bda[6]) { s_gatt_target_cleared = bda == NULL; }
void poom_ble_gatt_client_set_remote_device_name(const char *name) { (void)name; }
void poom_ble_gatt_client_set_recon_mode(bool enable) { (void)enable; }
void poom_ble_gatt_client_set_bonding(bool enable) { (void)enable; }

/* ======================================================================== */
/* LOOKOUT engine fake                                                      */
/* ======================================================================== */

#define FAKE_DEV_MAX 64
static lk_device_t s_dev[FAKE_DEV_MAX];
static int s_dev_count;
static lk_event_t s_ev[32];
static int s_ev_head;
static int s_ev_count;
static lk_config_t s_cfg;
static bool s_running;
static int s_starts;
static int s_stops;
static int s_stop_fail;   /* the next N stops time out (engine task still busy) */
static lk_hunt_status_t s_hunt;
static lk_stats_t s_stats;

uint32_t lk_now_ms(void)
{
    return (uint32_t)(g_fake_us / 1000LL);
}

esp_err_t lk_engine_start(const lk_config_t *cfg)
{
    if(s_running) return ESP_ERR_INVALID_STATE;
    s_cfg = *cfg;
    s_running = true;
    s_starts++;
    return ESP_OK;
}

esp_err_t lk_engine_stop(void)
{
    if(!s_running) return ESP_OK;
    if(s_stop_fail > 0)
    {
        s_stop_fail--;
        g_fake_us += 8000LL * 1000LL;   /* the engine's bounded wait */
        return ESP_ERR_TIMEOUT;
    }
    s_stops++;
    s_running = false;
    memset(&s_hunt, 0, sizeof(s_hunt));
    return ESP_OK;
}

bool lk_engine_running(void) { return s_running; }
void lk_engine_set_config(const lk_config_t *cfg) { s_cfg = *cfg; }
void lk_engine_get_config(lk_config_t *out) { *out = s_cfg; }
void lk_engine_clear(void) { s_dev_count = 0; }

static bool fake_visible_(const lk_device_t *d)
{
    return (s_cfg.category_mask & (1UL << d->category)) != 0U && d->confidence >= s_cfg.min_confidence;
}

bool lk_engine_counts(uint16_t counts[LK_CAT_COUNT], uint32_t *live_mask, uint32_t *total)
{
    if(!s_running) return false;
    memset(counts, 0, sizeof(uint16_t) * LK_CAT_COUNT);
    uint32_t live = 0;
    uint32_t sum = 0;
    for(int i = 0; i < s_dev_count; ++i)
    {
        if(!fake_visible_(&s_dev[i])) continue;
        counts[s_dev[i].category]++;
        sum++;
        if(lk_now_ms() - s_dev[i].last_ms <= LK_LIVE_MS) live |= 1UL << s_dev[i].category;
    }
    *live_mask = live;
    *total = sum;
    return true;
}

int lk_engine_devices(uint8_t category, lk_device_t *out, size_t cap)
{
    size_t n = 0;
    for(int i = 0; i < s_dev_count && n < cap; ++i)
    {
        if(!fake_visible_(&s_dev[i]) || (category != LK_CAT_NONE && s_dev[i].category != category)) continue;
        out[n++] = s_dev[i];
    }
    return (int)n;
}

static bool s_table_busy;

int lk_engine_device(uint8_t transport, const uint8_t addr[6], lk_device_t *out)
{
    if(!s_running || s_table_busy) return -1;
    for(int i = 0; i < s_dev_count; ++i)
    {
        if(s_dev[i].transport == transport && memcmp(s_dev[i].addr, addr, 6) == 0)
        {
            *out = s_dev[i];
            return 1;
        }
    }
    return 0;
}

bool lk_engine_pop_event(lk_event_t *out)
{
    if(s_ev_count == 0) return false;
    *out = s_ev[s_ev_head];
    s_ev_head = (s_ev_head + 1) % 32;
    s_ev_count--;
    return true;
}

void lk_engine_stats(lk_stats_t *out)
{
    *out = s_stats;
}

esp_err_t lk_engine_hunt_device(uint8_t transport, const uint8_t addr[6], uint8_t channel)
{
    if(!s_running) return ESP_ERR_INVALID_STATE;
    memset(&s_hunt, 0, sizeof(s_hunt));
    s_hunt.active = true;
    s_hunt.transport = transport;
    s_hunt.channel = channel;
    memcpy(s_hunt.addr, addr, 6);
    s_hunt.age_ms = UINT32_MAX;
    return ESP_OK;
}

esp_err_t lk_engine_hunt_category(uint8_t category)
{
    if(!s_running) return ESP_ERR_INVALID_STATE;
    memset(&s_hunt, 0, sizeof(s_hunt));
    s_hunt.active = true;
    s_hunt.by_category = true;
    s_hunt.category = category;
    s_hunt.transport = LK_TR_BLE;
    s_hunt.age_ms = UINT32_MAX;
    return ESP_OK;
}

void lk_engine_hunt_stop(void)
{
    memset(&s_hunt, 0, sizeof(s_hunt));
}

void lk_engine_hunt_status(lk_hunt_status_t *out)
{
    *out = s_hunt;
}

static void fake_device_(uint8_t cat, uint8_t conf, uint8_t tr, uint8_t last_octet, int8_t rssi, const char *name,
                         uint32_t age_ms, const char *evidence)
{
    lk_device_t *d = &s_dev[s_dev_count++];
    memset(d, 0, sizeof(*d));
    const uint8_t base[6] = {0x58, 0x8E, 0x81, 0x4C, 0x20, last_octet};
    memcpy(d->addr, base, 6);
    d->category = cat;
    d->confidence = conf;
    d->transport = tr;
    d->channel = tr == LK_TR_WIFI ? 6U : 0U;
    d->rssi = rssi;
    d->best_rssi = (int8_t)(rssi + 6);
    d->hits = 12;
    d->first_ms = lk_now_ms() - 60000U;
    d->last_ms = lk_now_ms() - age_ms;
    d->evidence = evidence;
    if(name != NULL) snprintf(d->name, sizeof(d->name), "%s", name);
}

static void fake_event_(uint8_t cat, int8_t rssi, const char *name)
{
    lk_event_t *e = &s_ev[(s_ev_head + s_ev_count) % 32];
    memset(e, 0, sizeof(*e));
    e->category = cat;
    e->confidence = LK_CONF_STRONG;
    e->rssi = rssi;
    e->addr[0] = 0x58;
    e->addr[5] = cat;
    if(name != NULL) snprintf(e->name, sizeof(e->name), "%s", name);
    s_ev_count++;
}

/* ======================================================================== */
/* Code under test                                                          */
/* ======================================================================== */

#include "../../applications/poom_app_pack/src/menu_lookout.c"
#include "lookout_vendor_table.inc"   /* vendor evidence shown on DETAIL */

void vTaskDelay(uint32_t ticks)
{
    g_fake_us += (int64_t)ticks * 1000;
    /* The real FX task exits on s_fx_stop; emulate it finishing. */
    if(s_fx_stop) s_fx_done = true;
}

/* ======================================================================== */
/* Helpers                                                                  */
/* ======================================================================== */

static const char *s_out_dir;

static void dump_screen_(lk_ui_t *ui, const char *name)
{
    draw_(ui, now_ms_());
    if(s_out_dir == NULL) return;
    char path[512];
    snprintf(path, sizeof(path), "%s/%s.bin", s_out_dir, name);
    FILE *f = fopen(path, "wb");
    if(f == NULL) return;
    fwrite(poom_arduboy_get_buffer(), 1, 1024, f);
    fclose(f);
}

/* No lit pixel may sit below the footer row or right of the screen; the
 * framebuffer clips, so check the drawing stayed inside the 128x64 area by
 * verifying the footer row (y 57..63) only holds footer content. */
static bool pixel_(int x, int y)
{
    const uint8_t *buf = poom_arduboy_get_buffer();
    return (buf[(y / 8) * 128 + x] >> (y % 8)) & 1U;
}

static lk_ui_t *new_ui_(void)
{
    lk_ui_t *ui = calloc(1, sizeof(*ui));
    ui->list = calloc(LK_LIST_CAP, sizeof(lk_device_t));
    prefs_defaults_(&ui->prefs);
    ui->fx_running = true;
    s_fx_queue = xQueueCreate(LK_FX_DEPTH, 1);
    return ui;
}

static void free_ui_(lk_ui_t *ui)
{
    vQueueDelete(s_fx_queue);
    s_fx_queue = NULL;
    free(ui->list);
    free(ui);
}

static int fx_pop_(void)
{
    uint8_t code;
    if(s_fx_queue == NULL || xQueueReceive(s_fx_queue, &code, 0) != pdTRUE) return -1;
    return code;
}

static void reset_fakes_(void)
{
    s_dev_count = 0;
    s_ev_head = 0;
    s_ev_count = 0;
    s_running = false;
    s_stop_fail = 0;
    s_on_receive = NULL;
    memset(&s_hunt, 0, sizeof(s_hunt));
    memset(&s_stats, 0, sizeof(s_stats));
}

/* ======================================================================== */
/* Tests                                                                    */
/* ======================================================================== */

static void test_prefs_(void)
{
    lk_prefs_t p;
    prefs_defaults_(&p);
    CHECK(prefs_valid_(&p));
    CHECK(p.mask == LK_CAT_MASK_ALL);
    CHECK(p.min_conf == LK_CONF_MEDIUM);
    CHECK(p.ble_active == 0U);       /* passive by default */
    CHECK(p.sd_log == 0U);
    lk_prefs_t bad = p;
    bad.volume = 50U;
    CHECK(!prefs_valid_(&bad));
    bad = p;
    bad.mask = 1UL << LK_CAT_COUNT;
    CHECK(!prefs_valid_(&bad));
    bad = p;
    bad.min_conf = LK_CONF_NONE;
    CHECK(!prefs_valid_(&bad));
    bad = p;
    bad.radios = LK_RADIOS_COUNT;
    CHECK(!prefs_valid_(&bad));

    /* Round trip through NVS, and a corrupt blob falls back to defaults. */
    lk_ui_t ui;
    memset(&ui, 0, sizeof(ui));
    prefs_defaults_(&ui.prefs);
    ui.prefs.mask = LK_CAT_BIT(LK_CAT_FLOCK) | LK_CAT_BIT(LK_CAT_AXON);
    ui.prefs.volume = 40U;
    ui.prefs_dirty = true;
    prefs_save_(&ui);
    CHECK(!ui.prefs_dirty);
    lk_prefs_t loaded;
    prefs_load_(&loaded);
    CHECK(loaded.mask == ui.prefs.mask && loaded.volume == 40U);
    s_nvs_blob[0] = 99U; /* wrong version */
    prefs_load_(&loaded);
    CHECK(loaded.mask == LK_CAT_MASK_ALL && loaded.volume == 60U);
    s_nvs_len = 0;
}

static void test_settings_(void)
{
    lk_ui_t *ui = new_ui_();
    for(uint8_t i = 0; i < SET_COUNT; ++i)
    {
        for(int k = 0; k < 7; ++k)
        {
            setting_change_(ui, s_settings[i], (k % 3) == 0 ? -1 : 1);
            CHECK(prefs_valid_(&ui->prefs));
            char v[12];
            setting_value_(&ui->prefs, s_settings[i], v, sizeof(v));
            CHECK(v[0] != '\0');
            /* label + value must fit a row: label at x=4, value right-aligned at 121 */
            CHECK(4 + 6 * (int)strlen(setting_label_(s_settings[i])) + 6 <= 121 - 6 * (int)strlen(v));
            CHECK(poom_arduboy_tiny_text_width(setting_hint_(&ui->prefs, s_settings[i])) <= 124);
        }
    }
    CHECK(step_pct_(100U, 1) == 20U && step_pct_(20U, -1) == 100U && step_pct_(60U, 1) == 80U);
    free_ui_(ui);
}

static void test_layout_(void)
{
    static const char *const footers[] = {
        "A:START|B:EXIT", "A:OPEN|B:EXIT", "<:MUTE|B:STOP", "<:UNMUTE|B:STOP",
        "A:LIST|>:HUNT|<:MUTE|B:STOP", "A:LIST|>:HUNT|<:UNMUTE|B:STOP", "B:BACK",
        "A:INFO|>:HUNT|B:BACK", "A:HUNT|B:BACK", "A:PEAK|<:MUTE|B:BACK", "A:PEAK|<:UNMUTE|B:BACK",
        "A:TOGGLE|B:SAVE", "A:CHANGE|<:PREV|B:SAVE",
    };
    for(size_t i = 0; i < sizeof(footers) / sizeof(footers[0]); ++i)
    {
        poom_arduboy_clear();
        const int16_t right = footer_(footers[i]);
        CHECK(right > 0 && right <= ARDUBOY_WIDTH - 1);
    }
    /* Hub hints, mode titles, category labels and titles fit their slots. */
    lk_ui_t *ui = new_ui_();
    for(uint8_t i = 0; i < HUB_COUNT; ++i)
    {
        char hint[40];
        hub_hint_(ui, i, hint, sizeof(hint));
        CHECK(poom_arduboy_tiny_text_width(hint) <= 122);
    }
    for(uint8_t m = 0; m < LK_MODE_COUNT; ++m)
    {
        CHECK(strlen(s_modes[m].title) <= 13U);   /* header + status text */
        CHECK(4 + 6 * (int)strlen(s_modes[m].title) <= 110);
    }
    for(uint8_t c = 0; c < LK_CAT_COUNT; ++c)
    {
        CHECK(strlen(lk_category_label(c)) <= 10U);            /* LIVE row: x 12..72 */
        CHECK(poom_arduboy_tiny_text_width(lk_category_title(c)) <= 124);
        CHECK(s_styles[c].beats != NULL && s_styles[c].beat_count > 0U);
        uint32_t total = 0;
        for(uint8_t b = 0; b < s_styles[c].beat_count; ++b)
        {
            total += s_styles[c].beats[b].ms;
            const uint8_t shape = s_styles[c].beats[b].frame & 0xF0U;
            CHECK(shape <= FR_MID);
        }
        CHECK(total >= 150U && total <= 1300U);   /* short, distinct signatures */
        /* every type gets a non-black color */
        CHECK(s_styles[c].rgb[0] + s_styles[c].rgb[1] + s_styles[c].rgb[2] > 0);
    }
    /* Every signature is unique (sequence of notes). */
    for(uint8_t a = 0; a < LK_CAT_COUNT; ++a)
    {
        for(uint8_t b = (uint8_t)(a + 1U); b < LK_CAT_COUNT; ++b)
        {
            const bool same = s_styles[a].beats == s_styles[b].beats ||
                              (s_styles[a].beat_count == s_styles[b].beat_count &&
                               memcmp(s_styles[a].beats, s_styles[b].beats,
                                      sizeof(lk_beat_t) * s_styles[a].beat_count) == 0);
            CHECK(!same);
        }
    }
    /* Header status text is dropped when it would overlap the title, and
     * drawn when it clears it. The header is inverted: background is lit. */
    poom_arduboy_clear();
    header_("GOOGLE TAG 192", "W149 99:59");
    bool plain = true;
    for(int x = 88; x <= 125; ++x)
        for(int y = 1; y <= 9; ++y) plain = plain && pixel_(x, y);
    CHECK(plain);
    poom_arduboy_clear();
    header_("RING 2", "W149 99:59");
    plain = true;
    for(int x = 88; x <= 125; ++x)
        for(int y = 1; y <= 9; ++y) plain = plain && pixel_(x, y);
    CHECK(!plain);
    /* Error words fit next to the longest mode title. */
    for(uint8_t m = 0; m < LK_MODE_COUNT; ++m)
        CHECK(2 + 6 * (int)strlen(s_modes[m].title) + 3 <= 125 - poom_arduboy_tiny_text_width("RADIO ERR"));
    free_ui_(ui);
}

static void test_fx_frames_(void)
{
    const uint8_t c[3] = {255, 10, 20};
    const uint8_t frames[] = {FR_OFF, FR_ALL, FR_DIM, FR_LEFT, FR_RIGHT, FR_WIPE | 3, FR_WIPE | 9, FR_WIPE | 15,
                              FR_DOT | 0, FR_DOT | 8, FR_DOT | 15, FR_QUAD, FR_MID | 1, FR_MID | 4, FR_MID | 15};
    for(size_t i = 0; i < sizeof(frames); ++i)
    {
        fx_frame_(frames[i], c, c);   /* must stay inside s_pix */
        int lit = 0;
        for(int k = 0; k < (int)LK_LED_COUNT; ++k) lit += (s_pix[k][0] | s_pix[k][1] | s_pix[k][2]) != 0U;
        if(frames[i] == FR_OFF) CHECK(lit == 0);
        if(frames[i] == FR_ALL) CHECK(lit == (int)LK_LED_COUNT);
        if(frames[i] == (FR_MID | 1)) CHECK(lit == 1);
        if(frames[i] == (FR_WIPE | 3)) CHECK(lit == 3);
    }
    /* Ambient: one LED per live type in that type's color. */
    lk_fx_state_t st;
    memset(&st, 0, sizeof(st));
    st.leds = true;
    st.scanning = true;
    st.live_count = 2;
    st.live[0] = LK_CAT_FLOCK;
    st.live[1] = LK_CAT_DRONE;
    s_fx_strip_ok = true;
    fx_ambient_(&st, 1200U);
    CHECK(s_pix[0][0] > 0U && s_pix[0][1] == 0U);   /* FLOCK red */
    CHECK(s_pix[1][1] > 0U && s_pix[1][0] == 0U);   /* DRONE green */
    CHECK((s_pix[2][0] | s_pix[2][1] | s_pix[2][2]) == 0U);
    st.leds = false;
    fx_ambient_(&st, 1200U);
    CHECK((s_pix[0][0] | s_pix[0][1] | s_pix[0][2]) == 0U);
    /* Hunt heartbeat interval runs 2000 ms (far) down to 250 ms (on top). */
    st.leds = true;
    st.sound = true;
    st.hunt = true;
    st.hunt_cat = LK_CAT_AXON;
    st.prox = 0;
    uint32_t beat_ms = 10000U;
    uint32_t gap = 0U;
    const int tones = s_tones;
    fx_hunt_(&st, 10000U, &beat_ms, &gap);
    CHECK(beat_ms == 10000U && gap == 2000U && s_tones == tones + 2);   /* lub-dub, next in 2 s */
    fx_hunt_(&st, 11999U, &beat_ms, &gap);
    CHECK(s_tones == tones + 2);
    st.prox = 1000;
    fx_hunt_(&st, 12000U, &beat_ms, &gap);
    CHECK(beat_ms == 12000U && gap == 250U && s_tones == tones + 4);
    /* Across the 49.7-day wrap of the millisecond clock. */
    beat_ms = 0xFFFFFF00U;
    gap = 400U;
    fx_hunt_(&st, 0x000000A0U, &beat_ms, &gap);   /* 416 ms later */
    CHECK(beat_ms == 0x000000A0U && gap == 250U);
    /* Lost: no beat, the first one comes 400 ms after the target is back. */
    st.hunt_lost = true;
    const int lost_tones = s_tones;
    fx_hunt_(&st, 20000U, &beat_ms, &gap);
    CHECK(beat_ms == 20000U && gap == 400U && s_tones == lost_tones);
    s_fx_strip_ok = false;
}

static void test_rows_and_alerts_(void)
{
    reset_fakes_();
    lk_ui_t *ui = new_ui_();
    scan_start_(ui, 0);
    CHECK(s_running && ui->scanning && ui->screen == SCR_LIVE);
    CHECK(s_cfg.category_mask == LK_CAT_MASK_ALL && s_cfg.min_confidence == LK_CONF_MEDIUM);
    CHECK(s_cfg.ble_active == false);
    CHECK(s_gatt_target_cleared);
    fake_device_(LK_CAT_AIRTAG, LK_CONF_MEDIUM, LK_TR_BLE, 1, -70, NULL, 1000, "Find My protocol");
    fake_device_(LK_CAT_AIRTAG, LK_CONF_MEDIUM, LK_TR_BLE, 2, -80, NULL, 30000, "Find My protocol");
    fake_device_(LK_CAT_FLOCK, LK_CONF_STRONG, LK_TR_WIFI, 3, -61, "Penguin-1234", 500, "Flock");
    fake_device_(LK_CAT_AXON, LK_CONF_STRONG, LK_TR_BLE, 4, -55, "AB3-7781", 200, "Axon");
    fake_device_(LK_CAT_RING, LK_CONF_WEAK, LK_TR_WIFI, 5, -50, NULL, 200, "Ring-like name");  /* below MEDIUM */
    poll_(ui, now_ms_());
    CHECK(ui->row_count == 3U);                     /* RING is filtered out by MIN MEDIUM */
    CHECK(ui->rows[0] == LK_CAT_FLOCK && ui->rows[1] == LK_CAT_AXON && ui->rows[2] == LK_CAT_AIRTAG);
    CHECK(ui->counts[LK_CAT_AIRTAG] == 2U && ui->counts[LK_CAT_RING] == 0U);
    for(uint8_t i = 0; i < ui->row_count; ++i) CHECK(ui->counts[ui->rows[i]] > 0U);

    /* Selection follows its category when rows are rebuilt. */
    ui->live_sel = 1;   /* AXON */
    fake_device_(LK_CAT_ALPR, LK_CONF_MEDIUM, LK_TR_WIFI, 6, -77, NULL, 100, "ALPR vendor");
    ui->poll.force = true;
    poll_(ui, now_ms_());
    CHECK(ui->rows[ui->live_sel] == LK_CAT_AXON);

    /* Three new types at once: each plays its own signature, best first,
     * spaced by the alert gap; a repeat inside the cooldown stays quiet. */
    while(fx_pop_() >= 0) {}
    fake_event_(LK_CAT_AIRTAG, -70, NULL);
    fake_event_(LK_CAT_FLOCK, -61, "Penguin-1234");
    fake_event_(LK_CAT_AXON, -55, "AB3-7781");
    uint32_t now = now_ms_();
    events_(ui, now);
    CHECK(fx_pop_() == LK_CAT_FLOCK);
    CHECK(fx_pop_() == -1);
    CHECK(strstr(ui->toast1, "FLOCK") != NULL);
    events_(ui, now + 500U);
    CHECK(fx_pop_() == -1);                          /* inside the gap */
    events_(ui, now + LK_ALERT_GAP_MS);
    CHECK(fx_pop_() == LK_CAT_AXON);
    events_(ui, now + 2U * LK_ALERT_GAP_MS);
    CHECK(fx_pop_() == LK_CAT_AIRTAG);
    fake_event_(LK_CAT_AIRTAG, -72, NULL);
    events_(ui, now + 3U * LK_ALERT_GAP_MS);
    CHECK(fx_pop_() == -1);                          /* AIRTAG cooldown is 20 s */
    fake_event_(LK_CAT_FLOCK, -60, NULL);
    events_(ui, now + 2U * LK_ALERT_GAP_MS + 6000U);
    CHECK(fx_pop_() == LK_CAT_FLOCK);                /* FLOCK cooldown is 5 s */
    CHECK((ui->flash_mask & LK_CAT_BIT(LK_CAT_FLOCK)) != 0U &&
          ui->flash_ms[LK_CAT_FLOCK] == now + 2U * LK_ALERT_GAP_MS + 6000U);

    /* Presence heartbeat only for FLOCK/ALPR/RAVEN/AXON/WATCH. */
    CHECK(s_fx.presence == LK_CAT_FLOCK);
    CHECK(s_fx.live_count >= 3U);

    CHECK(scan_stop_(ui));
    CHECK(!s_running && !ui->scanning && ui->screen == SCR_HUB);
    CHECK(s_fx.live_count == 0U && s_fx.presence == LK_CAT_NONE && !s_fx.scanning);
    free_ui_(ui);
}

static void test_presets_(void)
{
    reset_fakes_();
    lk_ui_t *ui = new_ui_();
    ui->prefs.radios = LK_RADIOS_WIFI;
    scan_start_(ui, 3);   /* TRACKER WATCH */
    CHECK(s_cfg.radios == LK_RADIOS_BLE && s_cfg.min_confidence == LK_CONF_MEDIUM);
    CHECK(s_cfg.category_mask == (LK_CAT_BIT(LK_CAT_AIRTAG) | LK_CAT_BIT(LK_CAT_SMARTTAG) |
                                  LK_CAT_BIT(LK_CAT_TILE) | LK_CAT_BIT(LK_CAT_GOOGLE)));
    CHECK(scan_stop_(ui));
    scan_start_(ui, 1);   /* FLOCK WATCH keeps the user's radios, counts weak matches */
    CHECK(s_cfg.radios == LK_RADIOS_WIFI && s_cfg.min_confidence == LK_CONF_WEAK);
    CHECK(scan_stop_(ui));
    /* An empty TARGETS list never starts a scan. */
    ui->prefs.mask = 0;
    const int starts = s_starts;
    scan_start_(ui, 0);
    CHECK(s_starts == starts && !ui->scanning && ui->screen == SCR_TARGETS);
    free_ui_(ui);
}

static void test_hunt_(void)
{
    reset_fakes_();
    lk_ui_t *ui = new_ui_();
    scan_start_(ui, 0);
    fake_device_(LK_CAT_AXON, LK_CONF_STRONG, LK_TR_BLE, 9, -80, "AB3-7781", 100, "Axon");
    ui->screen = SCR_DETAIL;
    ui->detail = s_dev[0];
    while(fx_pop_() >= 0) {}
    hunt_begin_(ui, false, &s_dev[0], LK_CAT_AXON);
    CHECK(ui->screen == SCR_HUNT && ui->hunt.active && ui->hunt.back == SCR_DETAIL);
    CHECK(s_fx.hunt && s_fx.hunt_cat == LK_CAT_AXON);
    hunt_poll_(ui, now_ms_());
    CHECK(ui->hunt.lost && !ui->hunt.seen);
    CHECK(fx_pop_() == -1);                       /* no "lost" jingle before first contact */

    s_hunt.have_sample = true;
    s_hunt.rssi = -90;
    s_hunt.samples = 1;
    s_hunt.age_ms = 100;
    hunt_poll_(ui, now_ms_());
    CHECK(!ui->hunt.lost && ui->hunt.seen);
    CHECK(fx_pop_() == FX_FOUND);
    CHECK(ui->hunt.prox == 0U);                   /* -90 dBm BLE = far */
    for(int i = 0; i < 30; ++i)
    {
        s_hunt.rssi = -45;
        s_hunt.samples++;
        hunt_poll_(ui, now_ms_());
    }
    CHECK(ui->hunt.prox >= 990U);                 /* converges to on-top */
    CHECK(ui->hunt.peak == -45);
    s_hunt.age_ms = 7000;                         /* BLE silent > 6 s */
    hunt_poll_(ui, now_ms_());
    CHECK(ui->hunt.lost);
    CHECK(fx_pop_() == FX_LOST);
    dump_screen_(ui, "07_hunt_lost");
    hunt_end_(ui);
    CHECK(ui->screen == SCR_DETAIL && !s_hunt.active && !s_fx.hunt);

    /* Events during a hunt never fire alerts (the hunt owns LEDs/buzzer). */
    hunt_begin_(ui, true, NULL, LK_CAT_AXON);
    fake_event_(LK_CAT_FLOCK, -60, NULL);
    while(fx_pop_() >= 0) {}
    events_(ui, now_ms_());
    CHECK(fx_pop_() == -1 && ui->pending_mask == 0U);
    hunt_end_(ui);
    CHECK(scan_stop_(ui));
    free_ui_(ui);
}

static void test_input_(void)
{
    /* Clicks and throttled UP/DOWN holds reach the queue; others are ignored. */
    s_input_queue = xQueueCreate(LK_INPUT_DEPTH, sizeof(lk_key_t));
    poom_sbus_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    button_event_msg_t ev = {.button = BUTTON_A, .event = BUTTON_SINGLE_CLICK, .ts_ms = 1000};
    msg.len = sizeof(ev);
    memcpy(msg.data, &ev, sizeof(ev));
    input_cb_(&msg, NULL);
    ev.event = BUTTON_PRESS_DOWN;
    memcpy(msg.data, &ev, sizeof(ev));
    input_cb_(&msg, NULL);
    ev.button = BUTTON_DOWN;
    ev.event = BUTTON_LONG_PRESS_HOLD;
    s_last_repeat_ms = 0;
    for(uint32_t t = 2000; t < 2400; t += 20)
    {
        ev.ts_ms = t;
        memcpy(msg.data, &ev, sizeof(ev));
        input_cb_(&msg, NULL);
    }
    msg.len = 2;   /* short payload */
    input_cb_(&msg, NULL);
    input_cb_(NULL, NULL);
    lk_key_t key;
    int n = 0;
    int downs = 0;
    while(xQueueReceive(s_input_queue, &key, 0) == pdTRUE)
    {
        ++n;
        downs += key.button == BUTTON_DOWN;
    }
    CHECK(n == 1 + downs && downs >= 3 && downs <= 4);
    vQueueDelete(s_input_queue);
    s_input_queue = NULL;
}

static void push_click_(uint8_t button)
{
    poom_sbus_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    button_event_msg_t ev = {.button = button, .event = BUTTON_SINGLE_CLICK, .ts_ms = 0};
    msg.len = sizeof(ev);
    memcpy(msg.data, &ev, sizeof(ev));
    CHECK(s_sub_cb != NULL);
    if(s_sub_cb != NULL) s_sub_cb(&msg, s_sub_user);
}

/* ---- Key scripts for the real UI task ----------------------------------- */

#define NO_KEY 0xFFU

typedef struct
{
    uint32_t wait_ms;       /* idle time before this step */
    uint8_t button;         /* clicked at this step, or NO_KEY */
    void (*action)(void);   /* run at this step (optional) */
} ui_step_t;

static const ui_step_t *s_script;
static size_t s_script_len;
static size_t s_script_pos;
static uint32_t s_script_idle;
static int s_fx_budget;     /* receives the alert task may still make */

static void script_hook_(QueueHandle_t q, TickType_t wait)
{
    if(q != NULL && q == s_fx_queue && s_fx_budget > 0 && --s_fx_budget == 0) s_fx_stop = true;
    if(q == NULL || q != s_input_queue || wait == 0U || q->count != 0U || s_script_pos >= s_script_len) return;
    const ui_step_t *st = &s_script[s_script_pos];
    if(s_script_idle < st->wait_ms)
    {
        s_script_idle += (uint32_t)wait;   /* the fake clock moves on in xQueueReceive */
        return;
    }
    s_script_idle = 0;
    s_script_pos++;
    if(st->action != NULL) st->action();
    if(st->button != NO_KEY) push_click_(st->button);
}

/* Runs the UI task (opened with menu_lookout_show) until it exits. */
static void run_script_(const ui_step_t *steps, size_t n)
{
    s_script = steps;
    s_script_len = n;
    s_script_pos = 0;
    s_script_idle = 0;
    s_on_receive = script_hook_;
    CHECK(s_ui_fn != NULL);
    if(s_ui_fn != NULL) s_ui_fn(s_ui_arg);
    s_on_receive = NULL;
    CHECK(s_script_pos == n);
}

/* The alert task runs a few frames: it plays what is queued and applies the
 * VOLUME and LED BRIGHT levels, then stops (the host has no scheduler). */
static void run_fx_(void)
{
    CHECK(s_fx_fn != NULL && s_fx_queue != NULL);
    if(s_fx_fn == NULL) return;
    s_fx_budget = 4;
    s_fx_fn(NULL);
    CHECK(s_fx_done);
    CHECK(s_volume == 40U);   /* LOOKOUT's own buzzer level while it runs */
}

static void check_toast_up_(void)
{
    const lk_ui_t *ui = s_ui;
    CHECK(ui != NULL && ui->screen == SCR_TARGETS && ui->toast_on && strcmp(ui->toast1, "NO TARGETS") == 0);
    CHECK(pixel_(1, ROW_Y0 + 3 * ROW_STEP - 1));   /* the toast box's border */
}

/* 3 s later the toast has ended, and the still TARGETS screen was redrawn
 * without it: what is shown equals a fresh draw. */
static void check_toast_gone_(void)
{
    lk_ui_t *ui = s_ui;
    CHECK(ui != NULL && !ui->toast_on);
    if(ui == NULL) return;
    static uint8_t shown[1024];
    memcpy(shown, poom_arduboy_get_buffer(), sizeof(shown));
    CHECK(!pixel_(1, ROW_Y0 + 3 * ROW_STEP - 1));
    draw_(ui, now_ms_());
    CHECK(memcmp(shown, poom_arduboy_get_buffer(), sizeof(shown)) == 0);
}

static void request_stop_(void)
{
    s_stop_fail = 1;    /* the first engine stop times out */
    s_ui_stop = true;   /* what menu_lookout_stop() sets */
}

static void test_lifecycle_(void)
{
    reset_fakes_();
    s_resume_count = 0;
    s_unsubscribes = 0;
    s_rainbow_running = true;
    s_rainbow_restarts = 0;
    s_volume = 100U;
    menu_lookout_show();
    CHECK(menu_lookout_is_active());
    CHECK(s_sub_cb != NULL && s_ui_fn != NULL);
    menu_lookout_show();   /* second open while active is ignored */
    CHECK(s_resume_count == 0);

    uint8_t vol_row = 0;
    for(uint8_t i = 0; i < SET_COUNT; ++i)
        if(s_settings[i] == SET_VOLUME) vol_row = i;
    /* Start LOOKOUT, mute, stop; SETTINGS: VOLUME 60 -> 40, the alert task
     * applies it, save; TARGETS: clear all, save; LOOKOUT refuses to start
     * and its toast clears on the still TARGETS screen; select all, save; exit. */
    ui_step_t steps[64];
    size_t n = 0;
    steps[n++] = (ui_step_t){0, BUTTON_A, NULL};       /* START LOOKOUT */
    steps[n++] = (ui_step_t){0, BUTTON_LEFT, NULL};    /* mute */
    steps[n++] = (ui_step_t){0, BUTTON_B, NULL};       /* stop -> hub */
    steps[n++] = (ui_step_t){0, BUTTON_UP, NULL};      /* wrap to SETTINGS */
    steps[n++] = (ui_step_t){0, BUTTON_A, NULL};       /* open SETTINGS */
    for(uint8_t i = 0; i < vol_row; ++i) steps[n++] = (ui_step_t){0, BUTTON_DOWN, NULL};
    steps[n++] = (ui_step_t){0, BUTTON_LEFT, NULL};    /* VOLUME 60 -> 40 */
    steps[n++] = (ui_step_t){0, NO_KEY, run_fx_};
    steps[n++] = (ui_step_t){0, BUTTON_B, NULL};       /* save -> hub (SETTINGS row) */
    steps[n++] = (ui_step_t){0, BUTTON_UP, NULL};      /* TARGETS row */
    steps[n++] = (ui_step_t){0, BUTTON_A, NULL};       /* open TARGETS */
    steps[n++] = (ui_step_t){0, BUTTON_DOWN, NULL};    /* CLEAR ALL */
    steps[n++] = (ui_step_t){0, BUTTON_A, NULL};
    steps[n++] = (ui_step_t){0, BUTTON_B, NULL};       /* save -> hub (TARGETS row) */
    steps[n++] = (ui_step_t){0, BUTTON_DOWN, NULL};    /* SETTINGS row */
    steps[n++] = (ui_step_t){0, BUTTON_DOWN, NULL};    /* wrap to LOOKOUT */
    steps[n++] = (ui_step_t){0, BUTTON_A, NULL};       /* nothing to scan for -> TARGETS */
    steps[n++] = (ui_step_t){0, NO_KEY, check_toast_up_};
    steps[n++] = (ui_step_t){3000, NO_KEY, check_toast_gone_};
    steps[n++] = (ui_step_t){0, BUTTON_A, NULL};       /* SELECT ALL */
    steps[n++] = (ui_step_t){0, BUTTON_B, NULL};       /* save -> hub */
    steps[n++] = (ui_step_t){0, BUTTON_B, NULL};       /* exit */
    const int writes = s_nvs_writes;
    const int starts = s_starts;
    run_script_(steps, n);
    CHECK(!menu_lookout_is_active());
    CHECK(s_resume_count == 1);
    CHECK(s_unsubscribes == 1 && s_sub_cb == NULL);
    CHECK(s_starts == starts + 1 && !s_running);
    CHECK(!s_strip_inited);                 /* LEDs handed back */
    CHECK(s_rainbow_running && s_rainbow_restarts == 1);
    CHECK(s_volume == 100U);                /* buzzer volume restored for other apps */
    CHECK(s_nvs_writes > writes);
    lk_prefs_t p;
    prefs_load_(&p);
    CHECK(p.sound == 0U && p.volume == 40U && p.mask == LK_CAT_MASK_ALL);
    CHECK(s_input_queue == NULL && s_fx_queue == NULL);

    /* A stop request while scanning waits for the radio engine, and retries
     * a stop that timed out, before THREAT DETECT closes. */
    const int stops = s_stops;
    menu_lookout_show();
    const ui_step_t req[] = {{0, BUTTON_A, NULL}, {0, NO_KEY, request_stop_}};
    run_script_(req, sizeof(req) / sizeof(req[0]));
    CHECK(!menu_lookout_is_active() && !s_running && s_stop_fail == 0 && s_stops == stops + 1);
    CHECK(s_resume_count == 2);

    /* A failed task start releases everything and resumes the menu. */
    s_fail_task_create = true;
    menu_lookout_show();
    s_fail_task_create = false;
    CHECK(!menu_lookout_is_active() && s_resume_count == 3 && s_sub_cb == NULL);
    s_nvs_len = 0;
}

/* menu_lookout_stop() reports whether the radios are free. */
static void test_stop_hook_(void)
{
    reset_fakes_();
    s_resume_count = 0;
    CHECK(menu_lookout_stop());                  /* nothing open, nothing running */
    s_running = true;                            /* an engine left by a stop that timed out */
    s_stop_fail = 1;
    CHECK(!menu_lookout_stop());                 /* still busy: the radios are not free */
    CHECK(menu_lookout_stop() && !s_running);    /* a later call finishes the stop */

    menu_lookout_show();
    CHECK(menu_lookout_is_active());
    CHECK(!menu_lookout_stop());                 /* its task did not get to run: not closed */
    s_ui_fn(s_ui_arg);                           /* it sees the request and closes */
    CHECK(!menu_lookout_is_active() && s_resume_count == 1);
    CHECK(menu_lookout_stop());
    s_nvs_len = 0;
}

/* The radio engine does not stop in time: THREAT DETECT stays in the scan
 * and says so; B (or the next start) finishes the stop. */
static void test_stop_busy_(void)
{
    reset_fakes_();
    lk_ui_t *ui = new_ui_();
    scan_start_(ui, 0);
    s_stop_fail = 1;
    CHECK(!scan_stop_(ui));
    CHECK(ui->scanning && s_running && ui->screen == SCR_LIVE && ui->toast_on && strcmp(ui->toast1, "RADIO BUSY") == 0);
    CHECK(key_(ui, BUTTON_B));
    CHECK(!ui->scanning && !s_running && ui->screen == SCR_HUB);

    /* During a hunt: the hunt ends, the scan stays. */
    scan_start_(ui, 0);
    hunt_begin_(ui, true, NULL, LK_CAT_AXON);
    CHECK(ui->screen == SCR_HUNT && s_fx.hunt);
    s_stop_fail = 1;
    CHECK(!scan_stop_(ui));
    CHECK(ui->scanning && !ui->hunt.active && !s_fx.hunt && ui->screen == SCR_LIVE);
    CHECK(scan_stop_(ui));

    /* A start that finds an engine left running stops it first ... */
    s_running = true;
    const int starts = s_starts;
    scan_start_(ui, 0);
    CHECK(ui->scanning && s_starts == starts + 1);
    CHECK(scan_stop_(ui));
    /* ... and starts nothing while it still cannot stop. */
    s_running = true;
    s_stop_fail = 1;
    scan_start_(ui, 0);
    CHECK(!ui->scanning && s_starts == starts + 1 && ui->screen == SCR_HUB && strcmp(ui->toast1, "RADIO BUSY") == 0);
    s_running = false;
    free_ui_(ui);
}

static void test_screens_(void)
{
    reset_fakes_();
    lk_ui_t *ui = new_ui_();
    ui->prefs.mask &= ~LK_CAT_BIT(LK_CAT_IBEACON);
    dump_screen_(ui, "00_hub");
    ui->hub_sel = 1;
    dump_screen_(ui, "00b_hub_flock_watch");

    scan_start_(ui, 0);
    s_stats.phase = LK_PHASE_BLE;
    s_stats.elapsed_ms = 42000;
    s_stats.ble_adverts = 1834;
    s_stats.wifi_frames = 5210;
    s_stats.rules_loaded = 3;
    ui->poll.force = true;
    poll_(ui, now_ms_());
    ui->anim = 5;
    dump_screen_(ui, "01_live_listening");
    /* A radio that keeps failing and a bad watch-list line are shown. */
    s_stats.ble_error = ESP_FAIL;
    s_stats.rules_bad_line = 7;
    ui->poll.force = true;
    poll_(ui, now_ms_());
    dump_screen_(ui, "01b_live_ble_error");
    s_stats.ble_error = ESP_OK;
    s_stats.rules_bad_line = 0;

    fake_device_(LK_CAT_FLOCK, LK_CONF_STRONG, LK_TR_WIFI, 3, -61, "Penguin-1234", 500,
                 "Flock OUI + wildcard probe IE fingerprint; spoofable");
    fake_device_(LK_CAT_FLOCK, LK_CONF_MEDIUM, LK_TR_BLE, 7, -74, NULL, 25000, "Xuntong company + Flock battery name");
    fake_device_(LK_CAT_AXON, LK_CONF_STRONG, LK_TR_BLE, 4, -55, "AB3-7781", 200,
                 "Axon/TASER CID 034D + assigned service; recording unknown");
    fake_device_(LK_CAT_GLASSES, LK_CONF_MEDIUM, LK_TR_BLE, 8, -66, "RB Meta 03", 900,
                 "Meta/Luxottica + Meta service; recording unknown");
    fake_device_(LK_CAT_DRONE, LK_CONF_STRONG, LK_TR_WIFI, 10, -83, "1581F5FKD229400", 4000,
                 "Decoded Remote ID broadcast; identity self-reported");
    for(uint8_t i = 0; i < 12; ++i)
        fake_device_(LK_CAT_AIRTAG, LK_CONF_MEDIUM, LK_TR_BLE, (uint8_t)(20 + i), (int8_t)(-60 - i), NULL,
                     i < 4 ? 1000U : 40000U, "Find My protocol; AirTag or other accessory");
    fake_device_(LK_CAT_RING, LK_CONF_MEDIUM, LK_TR_WIFI, 40, -71, "Ring-4C20", 2000, "Ring vendor");
    s_stats.phase = LK_PHASE_WIFI;
    s_stats.channel = 149;
    s_stats.elapsed_ms = 754000;
    ui->poll.force = true;
    poll_(ui, now_ms_());
    ui->live_sel = 1;
    dump_screen_(ui, "02_live_rows");
    CHECK(ui->row_count == 6U);

    fake_event_(LK_CAT_GLASSES, -66, "RB Meta 03");
    ui->any_alert = false;
    events_(ui, now_ms_());
    ui->flash_mask &= ~LK_CAT_BIT(LK_CAT_GLASSES);
    dump_screen_(ui, "03_live_alert_toast");
    ui->toast_on = false;

    /* AIRTAG list */
    ui->live_sel = 5;
    for(uint8_t i = 0; i < ui->row_count; ++i)
        if(ui->rows[i] == LK_CAT_AIRTAG) ui->live_sel = i;
    key_(ui, BUTTON_A);
    CHECK(ui->screen == SCR_CATEGORY && ui->cat == LK_CAT_AIRTAG && ui->list_count == 12);
    key_(ui, BUTTON_DOWN);
    key_(ui, BUTTON_DOWN);
    dump_screen_(ui, "04_category_airtag");
    /* the selection sticks to its device when the list order changes */
    const uint8_t sel_addr5 = ui->list[ui->cat_sel].addr[5];
    lk_device_t tmp = s_dev[s_dev_count - 1];
    memmove(&s_dev[1], &s_dev[0], sizeof(lk_device_t) * (size_t)(s_dev_count - 1));
    s_dev[0] = tmp;
    list_refresh_(ui);
    CHECK(ui->list[ui->cat_sel].addr[5] == sel_addr5);
    key_(ui, BUTTON_B);

    /* FLOCK list -> detail */
    ui->live_sel = 0;
    key_(ui, BUTTON_A);
    CHECK(ui->screen == SCR_CATEGORY && ui->cat == LK_CAT_FLOCK);
    dump_screen_(ui, "05_category_flock");
    key_(ui, BUTTON_A);
    CHECK(ui->screen == SCR_DETAIL);
    dump_screen_(ui, "06_detail_flock");

    /* Hunt from the detail screen */
    key_(ui, BUTTON_A);
    CHECK(ui->screen == SCR_HUNT);
    dump_screen_(ui, "07_hunt_searching");
    s_hunt.have_sample = true;
    s_hunt.rssi = -58;
    s_hunt.samples = 1;
    s_hunt.age_ms = 200;
    s_hunt.channel = 6;
    s_hunt.transport = LK_TR_WIFI;
    hunt_poll_(ui, now_ms_());
    s_hunt.samples = 2;
    s_hunt.rssi = -52;
    g_fake_us += 1100000;
    hunt_poll_(ui, now_ms_());
    dump_screen_(ui, "08_hunt_close");
    key_(ui, BUTTON_B);
    CHECK(ui->screen == SCR_DETAIL);

    /* Category hunt from LIVE */
    key_(ui, BUTTON_B);
    key_(ui, BUTTON_B);
    CHECK(ui->screen == SCR_LIVE);
    ui->live_sel = 1;   /* AXON */
    key_(ui, BUTTON_RIGHT);
    CHECK(ui->screen == SCR_HUNT && ui->hunt.by_category);
    dump_screen_(ui, "09a_hunt_category_wait");
    CHECK(ui->hunt.label[0] == '\0');
    s_hunt.have_sample = true;
    s_hunt.rssi = -79;
    s_hunt.samples = 5;
    s_hunt.age_ms = 2300;
    {
        const uint8_t axon[6] = {0x58, 0x8E, 0x81, 0x4C, 0x20, 4};
        memcpy(s_hunt.addr, axon, 6);
    }
    hunt_poll_(ui, now_ms_());
    CHECK(strcmp(ui->hunt.label, "AB3-7781") == 0 && ui->hunt.label_named);
    dump_screen_(ui, "09_hunt_category");
    /* A member without a name shows its address until a name turns up. */
    {
        const uint8_t anon[6] = {0x58, 0x8E, 0x81, 0x4C, 0x20, 0x77};
        memcpy(s_hunt.addr, anon, 6);
    }
    s_hunt.samples = 6;
    s_hunt.rssi = -65;
    hunt_poll_(ui, now_ms_());
    CHECK(strcmp(ui->hunt.label, "588E81:4C2077") == 0 && !ui->hunt.label_named);
    CHECK(ui->hunt.ema_x10 == -650);               /* new member: smoothing restarts, no blend */
    fake_device_(LK_CAT_AXON, LK_CONF_STRONG, LK_TR_BLE, 0x77, -70, "AB4-0001", 100, "Axon");
    hunt_poll_(ui, now_ms_());
    CHECK(!ui->hunt.label_named);                  /* looked up at most once a second */
    g_fake_us += 1100000;
    hunt_poll_(ui, now_ms_());
    CHECK(strcmp(ui->hunt.label, "AB4-0001") == 0 && ui->hunt.label_named);
    s_dev_count--;
    key_(ui, BUTTON_B);

    CHECK(scan_stop_(ui));
    ui->screen = SCR_TARGETS;
    ui->tgt_sel = 4;
    dump_screen_(ui, "10_targets");
    ui->screen = SCR_SETTINGS;
    ui->set_sel = 2;
    dump_screen_(ui, "11_settings");
    ui->set_sel = 8;
    dump_screen_(ui, "12_settings_scrolled");

    /* Busy screens */
    busy_screen_("FLOCK WATCH", "STARTING...");
    if(s_out_dir != NULL)
    {
        char path[512];
        snprintf(path, sizeof(path), "%s/13_starting.bin", s_out_dir);
        FILE *f = fopen(path, "wb");
        if(f != NULL)
        {
            fwrite(poom_arduboy_get_buffer(), 1, 1024, f);
            fclose(f);
        }
    }
    free_ui_(ui);
}

/* Characters the 3x5 font can draw (lowercase is drawn as uppercase). */
static bool tiny_ok_(const char *s)
{
    for(; *s != '\0'; ++s)
    {
        const char c = *s;
        if(!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == ':' || c == '-' ||
             c == '.' || c == '/' || c == ' '))
            return false;
    }
    return true;
}

static void test_text_fit_(void)
{
    char out[64];
    tiny_fit_("Flock OUI + wildcard probe IE fingerprint; spoofable", out, sizeof(out));
    CHECK(strcmp(out, "FLOCK OUI AND WILDCARD PROBE IE FINGERPRINT. SPOOFABLE") == 0);
    tiny_fit_("Camera glasses (Meta/Snap)", out, sizeof(out));
    CHECK(strcmp(out, "CAMERA GLASSES META/SNAP") == 0);
    tiny_fit_("Galaxy S23+", out, sizeof(out));
    CHECK(strcmp(out, "GALAXY S23") == 0);
    tiny_fit_("ESP_ERR_NO_MEM", out, sizeof(out));
    CHECK(strcmp(out, "ESP ERR NO MEM") == 0);
    tiny_fit_("  Bob's  phone, 2 ", out, sizeof(out));
    CHECK(strcmp(out, "BOBS PHONE 2") == 0);
    tiny_fit_("Rock & Roll", out, sizeof(out));
    CHECK(strcmp(out, "ROCK AND ROLL") == 0);
    tiny_fit_(NULL, out, sizeof(out));
    CHECK(out[0] == '\0');
    char small[4];
    tiny_fit_("ABCDEF", small, sizeof(small));
    CHECK(strcmp(small, "ABC") == 0);
    tiny_fit_("A + B", small, sizeof(small));
    CHECK(strcmp(small, "A A") == 0);   /* truncates inside a replacement, never overflows */
    /* A phrase ends with one '.', with no space before it. */
    tiny_fit_("Pager?! maybe", out, sizeof(out));
    CHECK(strcmp(out, "PAGER. MAYBE") == 0);
    tiny_fit_("End. ; next", out, sizeof(out));
    CHECK(strcmp(out, "END. NEXT") == 0);
    tiny_fit_("word ; next", out, sizeof(out));
    CHECK(strcmp(out, "WORD. NEXT") == 0);
    tiny_fit_("; lead", out, sizeof(out));
    CHECK(strcmp(out, "LEAD") == 0);

    /* Type titles and the TARGETS hints read cleanly on one tiny line. */
    for(uint8_t c = 0; c < LK_CAT_COUNT; ++c)
    {
        tiny_fit_(lk_category_title(c), out, sizeof(out));
        CHECK(out[0] != '\0' && tiny_ok_(out));
        CHECK(poom_arduboy_tiny_text_width(out) <= 124);
    }
    CHECK(poom_arduboy_tiny_text_width("LOOKOUT COUNTS CHECKED TYPES") <= 124);
    lk_ui_t *ui = new_ui_();
    for(uint8_t i = 0; i < HUB_COUNT; ++i)
    {
        char hint[40];
        hub_hint_(ui, i, hint, sizeof(hint));
        CHECK(tiny_ok_(hint));
    }
    for(uint8_t i = 0; i < SET_COUNT; ++i) CHECK(tiny_ok_(setting_hint_(&ui->prefs, s_settings[i])));
    free_ui_(ui);

    /* Every evidence string the classifier can report (each lk_m_() literal in
     * poom_lookout_sig.c) fits the DETAIL screen's two tiny lines. */
    char path[1024];
    const char *self = __FILE__;
    const char *cut = strstr(self, "tests/host/");
    if(cut == NULL) cut = strstr(self, "tests\\host\\");   /* Windows paths */
    const int prefix = cut != NULL ? (int)(cut - self) : 0;
    snprintf(path, sizeof(path), "%.*sapplications/poom_lookout/src/poom_lookout_sig.c", prefix, self);
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL);
    if(f == NULL) return;
    static char src[262144];
    const size_t n = fread(src, 1, sizeof(src) - 1U, f);
    fclose(f);
    src[n] = '\0';
    CHECK(n < sizeof(src) - 1U);
    int found = 0;
    for(const char *p = strstr(src, "lk_m_("); p != NULL; p = strstr(p + 1, "lk_m_("))
    {
        const char *q = p + 6;
        while(*q != '\0' && *q != '"' && *q != ';' && *q != '{') ++q;
        if(*q != '"') continue;
        char ev[256];
        size_t len = 0;
        while(*q == '"')
        {
            ++q;
            while(*q != '\0' && *q != '"' && len + 1U < sizeof(ev))
            {
                if(*q == '\\' && q[1] != '\0') ++q;
                ev[len++] = *q++;
            }
            if(*q == '"') ++q;
            while(*q == ' ' || *q == '\n' || *q == '\r' || *q == '\t') ++q;
        }
        ev[len] = '\0';
        char fit[72];
        tiny_fit_(ev, fit, sizeof(fit));
        const uint8_t lines = tiny_wrap_(-100, fit, 0U);
        if(lines < 1U || lines > 2U) fprintf(stderr, "evidence needs %u lines: %s\n", (unsigned)lines, ev);
        CHECK(lines >= 1U && lines <= 2U);
        CHECK(strlen(fit) + 1U < sizeof(fit));
        CHECK(tiny_ok_(fit));
        CHECK(strstr(fit, "..") == NULL);
        ++found;
    }
    CHECK(found >= 50);

    /* So does every vendor text from tools/lookout/vendor_prefixes.csv,
     * which the DETAIL screen shows for a vendor-prefix match. */
    const size_t texts = sizeof(s_lk_vendor_evidence) / sizeof(s_lk_vendor_evidence[0]);
    CHECK(texts >= 10U);
    for(size_t i = 0; i < texts; ++i)
    {
        char fit[72];
        tiny_fit_(s_lk_vendor_evidence[i], fit, sizeof(fit));
        const uint8_t lines = tiny_wrap_(-100, fit, 0U);
        if(lines < 1U || lines > 2U) fprintf(stderr, "vendor text needs %u lines: %s\n", (unsigned)lines, s_lk_vendor_evidence[i]);
        CHECK(lines >= 1U && lines <= 2U);
        CHECK(strlen(fit) + 1U < sizeof(fit) && tiny_ok_(fit) && strstr(fit, "..") == NULL);
    }
    for(size_t i = 0; i < sizeof(s_lk_vendor_prefixes) / sizeof(s_lk_vendor_prefixes[0]); ++i)
        CHECK(s_lk_vendor_prefixes[i].evidence < texts && s_lk_vendor_prefixes[i].category < LK_CAT_COUNT);
}

static void snapshot_(uint8_t out[1024])
{
    memcpy(out, poom_arduboy_get_buffer(), 1024);
}

static bool rows_equal_(const uint8_t *a, const uint8_t *b, int y0, int y1)
{
    for(int y = y0; y <= y1; ++y)
        for(int x = 0; x < 128; ++x)
            if(((a[(y / 8) * 128 + x] >> (y % 8)) & 1U) != ((b[(y / 8) * 128 + x] >> (y % 8)) & 1U)) return false;
    return true;
}

static void test_toast_rows_(void)
{
    reset_fakes_();
    lk_ui_t *ui = new_ui_();
    scan_start_(ui, 0);
    fake_device_(LK_CAT_FLOCK, LK_CONF_STRONG, LK_TR_WIFI, 1, -61, "Penguin-1234", 500, "Flock");
    fake_device_(LK_CAT_AXON, LK_CONF_STRONG, LK_TR_BLE, 2, -55, "AB3-7781", 200, "Axon");
    fake_device_(LK_CAT_RING, LK_CONF_MEDIUM, LK_TR_WIFI, 3, -71, "Ring-4C20", 2000, "Ring");
    fake_device_(LK_CAT_DRONE, LK_CONF_STRONG, LK_TR_WIFI, 4, -83, NULL, 4000, "Drone");
    fake_device_(LK_CAT_TILE, LK_CONF_MEDIUM, LK_TR_BLE, 5, -77, NULL, 4000, "Tile");
    ui->poll.force = true;
    poll_(ui, now_ms_());
    const uint32_t now = now_ms_();
    uint8_t plain[1024];
    uint8_t toasted[1024];
    ui->toast_on = false;
    draw_(ui, now);
    snapshot_(plain);
    toast_(ui, "NEW FLOCK", "PENGUIN-1234  -61DBM");
    draw_(ui, now);
    snapshot_(toasted);
    CHECK(rows_equal_(plain, toasted, 0, ROW_Y0 + 3 * ROW_STEP - 2));      /* first three rows untouched */
    CHECK(rows_equal_(plain, toasted, FOOTER_Y, 63));                       /* footer untouched */
    CHECK(!rows_equal_(plain, toasted, ROW_Y0 + 3 * ROW_STEP - 1, FOOTER_Y - 1));
    toast_(ui, "SOUND OFF", NULL);
    draw_(ui, now);
    snapshot_(toasted);
    CHECK(rows_equal_(plain, toasted, 0, FOOTER_Y - 12));
    CHECK(rows_equal_(plain, toasted, FOOTER_Y, 63));
    CHECK(scan_stop_(ui));
    free_ui_(ui);
}

static void test_detail_gone_(void)
{
    reset_fakes_();
    lk_ui_t *ui = new_ui_();
    scan_start_(ui, 0);
    fake_device_(LK_CAT_RING, LK_CONF_STRONG, LK_TR_WIFI, 9, -60, "Ring-1", 100, "Ring doorbell/camera vendor");
    ui->detail = s_dev[0];
    ui->detail_found = true;
    ui->screen = SCR_DETAIL;
    ui->detail_poll.force = true;
    s_table_busy = true;
    poll_(ui, now_ms_());
    CHECK(ui->detail_found);                  /* a busy table never reads as GONE */
    s_table_busy = false;
    s_dev[0].rssi = -58;
    ui->detail_poll.force = true;
    poll_(ui, now_ms_());
    CHECK(ui->detail_found && ui->detail.rssi == -58);
    s_dev_count = 0;                          /* evicted from the table */
    ui->detail_poll.force = true;
    poll_(ui, now_ms_());
    CHECK(!ui->detail_found && strcmp(ui->detail.name, "Ring-1") == 0);

    /* Worst-case numbers stay inside the screen (nothing in columns 126-127). */
    lk_device_t *d = &ui->detail;
    d->rssi = -100;
    d->best_rssi = -100;
    d->hits = 65535;
    d->channel = 149;
    d->last_ms = lk_now_ms() - 3599000U;
    for(int pass = 0; pass < 2; ++pass)
    {
        d->transport = pass == 0 ? LK_TR_WIFI : LK_TR_BLE;
        d->addr_type = 1;
        draw_(ui, now_ms_());
        bool clear = true;
        for(int y = HEADER_H; y < FOOTER_Y; ++y) clear = clear && !pixel_(126, y) && !pixel_(127, y);
        CHECK(clear);
    }
    char ago[8];
    age_text_(59000U, ago, sizeof(ago));
    CHECK(strcmp(ago, "59S") == 0);
    age_text_(3599000U, ago, sizeof(ago));
    CHECK(strcmp(ago, "59M") == 0);
    age_text_(7300000U, ago, sizeof(ago));
    CHECK(strcmp(ago, "2H") == 0);
    dump_screen_(ui, "06b_detail_gone_ble");
    CHECK(scan_stop_(ui));
    free_ui_(ui);
}

static bool region_equal_(const uint8_t *a, const uint8_t *b, int x0, int x1, int y0, int y1)
{
    for(int y = y0; y <= y1; ++y)
        for(int x = x0; x <= x1; ++x)
            if(((a[(y / 8) * 128 + x] >> (y % 8)) & 1U) != ((b[(y / 8) * 128 + x] >> (y % 8)) & 1U)) return false;
    return true;
}

/* Radio and SD log errors, and a bad watch-list line, reach the screen. */
static void test_status_(void)
{
    lk_stats_t st;
    char out[16];
    memset(&st, 0, sizeof(st));
    st.phase = LK_PHASE_WIFI;
    st.channel = 6;
    st.elapsed_ms = 83000;
    phase_text_(&st, out, sizeof(out));
    CHECK(strcmp(out, "W6 1:23") == 0);
    st.log_failed = true;
    phase_text_(&st, out, sizeof(out));
    CHECK(strcmp(out, "LOG ERR") == 0);
    st.wifi_error = ESP_FAIL;
    phase_text_(&st, out, sizeof(out));
    CHECK(strcmp(out, "WIFI ERR") == 0);
    st.ble_error = ESP_ERR_NO_MEM;
    phase_text_(&st, out, sizeof(out));
    CHECK(strcmp(out, "RADIO ERR") == 0);
    st.wifi_error = ESP_OK;
    phase_text_(&st, out, sizeof(out));
    CHECK(strcmp(out, "BLE ERR") == 0);

    static uint8_t shown[1024];
    reset_fakes_();
    lk_ui_t *ui = new_ui_();
    scan_start_(ui, 0);
    fake_device_(LK_CAT_FLOCK, LK_CONF_STRONG, LK_TR_WIFI, 1, -61, "Penguin-1234", 500, "Flock");
    s_stats.phase = LK_PHASE_WIFI;
    s_stats.channel = 11;
    s_stats.ble_error = ESP_FAIL;      /* BLE keeps failing while Wi-Fi finds things */
    ui->poll.force = true;
    ui->redraw = false;
    poll_(ui, now_ms_());
    CHECK(ui->redraw && ui->row_count == 1U);
    draw_(ui, now_ms_());
    memcpy(shown, poom_arduboy_get_buffer(), sizeof(shown));
    poom_arduboy_clear();
    header_(mode_title_(ui), "BLE ERR");
    CHECK(rows_equal_(shown, poom_arduboy_get_buffer(), 0, HEADER_H - 1));   /* on the list, not only the radar */
    dump_screen_(ui, "02b_live_rows_ble_error");

    /* The SD log stops: one toast per scan, then LOG ERR in the header. */
    s_stats.ble_error = ESP_OK;
    s_stats.log_failed = true;
    ui->poll.force = true;
    poll_(ui, now_ms_());
    CHECK(ui->toast_on && strcmp(ui->toast1, "SD LOG STOPPED") == 0 && tiny_ok_(ui->toast2));
    ui->toast_on = false;
    ui->poll.force = true;
    poll_(ui, now_ms_());
    CHECK(!ui->toast_on);
    draw_(ui, now_ms_());
    memcpy(shown, poom_arduboy_get_buffer(), sizeof(shown));
    poom_arduboy_clear();
    header_(mode_title_(ui), "LOG ERR");
    CHECK(rows_equal_(shown, poom_arduboy_get_buffer(), 0, HEADER_H - 1));
    s_stats.log_failed = false;

    /* The radar names the first skipped targets.csv line. */
    s_dev_count = 0;
    s_stats.rules_bad_line = 12;
    ui->poll.force = true;
    poll_(ui, now_ms_());
    CHECK(ui->row_count == 0U);
    draw_(ui, now_ms_());
    memcpy(shown, poom_arduboy_get_buffer(), sizeof(shown));
    poom_arduboy_clear();
    tiny_right_(123, 36, "BAD L12");
    CHECK(region_equal_(shown, poom_arduboy_get_buffer(), 82, 127, 34, 41));
    s_stats.rules_bad_line = 0;

    /* A hunt whose radio fails says so instead of waiting quietly. */
    hunt_begin_(ui, true, NULL, LK_CAT_FLOCK);   /* the fake engine hunts on BLE */
    s_stats.ble_error = ESP_FAIL;
    ui->poll.force = true;
    poll_(ui, now_ms_());
    draw_(ui, now_ms_());
    memcpy(shown, poom_arduboy_get_buffer(), sizeof(shown));
    poom_arduboy_clear();
    header_("HUNT FLOCK", "BLE ERR");
    CHECK(rows_equal_(shown, poom_arduboy_get_buffer(), 0, HEADER_H - 1));
    poom_arduboy_clear();
    tiny_center_(47, "RADIO FAILED  RETRYING");
    CHECK(rows_equal_(shown, poom_arduboy_get_buffer(), 46, 52));
    dump_screen_(ui, "07b_hunt_radio_error");
    s_stats.ble_error = ESP_OK;
    hunt_end_(ui);
    CHECK(scan_stop_(ui));

    /* A new scan warns about the log again. */
    scan_start_(ui, 0);
    s_stats.log_failed = true;
    ui->poll.force = true;
    poll_(ui, now_ms_());
    CHECK(ui->toast_on && strcmp(ui->toast1, "SD LOG STOPPED") == 0);
    s_stats.log_failed = false;
    CHECK(scan_stop_(ui));
    free_ui_(ui);
}

/* Is the LIVE row at screen row `r` drawn with the selection bar? */
static bool row_barred_(int r)
{
    return pixel_(0, ROW_Y0 + r * ROW_STEP);
}

/* Move the fake clock to the next moment a flashing row shows its bar. */
static void to_blink_on_(void)
{
    const uint32_t t = now_ms_();
    g_fake_us += (int64_t)(400U - (t % 400U)) * 1000LL;
}

/* Polls, lists, details and row flashes keep working at any uptime. */
static void test_long_uptime_ui_(void)
{
    const int64_t saved = g_fake_us;
    const int64_t starts[3] = {(1LL << 31) + 5000LL, (1LL << 31) - 300LL, (1LL << 32) - 300LL};
    for(int k = 0; k < 3; ++k)
    {
        g_fake_us = starts[k] * 1000LL;
        reset_fakes_();
        lk_ui_t *ui = new_ui_();
        scan_start_(ui, 0);
        fake_device_(LK_CAT_FLOCK, LK_CONF_STRONG, LK_TR_WIFI, 1, -60, "Penguin-1", 100, "Flock");
        poll_(ui, now_ms_());
        CHECK(ui->counts[LK_CAT_FLOCK] == 1U && ui->row_count == 1U);   /* the first poll comes at once */
        fake_device_(LK_CAT_AXON, LK_CONF_STRONG, LK_TR_BLE, 2, -60, "AB3-7781", 100, "Axon");
        g_fake_us += (int64_t)(LK_POLL_MS + 10U) * 1000LL;
        poll_(ui, now_ms_());
        CHECK(ui->counts[LK_CAT_AXON] == 1U && ui->row_count == 2U);
        /* No row flashes before a device is announced. */
        ui->live_sel = 1;
        to_blink_on_();
        draw_(ui, now_ms_());
        CHECK(!row_barred_(0) && row_barred_(1));
        /* A new FLOCK device: the row flashes, then stops for good. */
        fake_event_(LK_CAT_FLOCK, -60, "Penguin-2");
        poll_(ui, now_ms_());
        to_blink_on_();
        draw_(ui, now_ms_());
        CHECK(row_barred_(0));
        g_fake_us += (int64_t)(LK_FLASH_MS + 10U) * 1000LL;
        poll_(ui, now_ms_());
        CHECK(ui->flash_mask == 0U);
        g_fake_us += (1LL << 31) * 1000LL;   /* 24.9 days later, still quiet */
        poll_(ui, now_ms_());
        to_blink_on_();
        draw_(ui, now_ms_());
        CHECK(!row_barred_(0));
        /* The device list and the detail screen refresh. */
        ui->live_sel = 0;
        CHECK(key_(ui, BUTTON_A));
        CHECK(ui->screen == SCR_CATEGORY && ui->cat == LK_CAT_FLOCK && ui->list_count == 1);
        fake_device_(LK_CAT_FLOCK, LK_CONF_STRONG, LK_TR_BLE, 3, -70, NULL, 100, "Flock");
        g_fake_us += (int64_t)(LK_LIST_POLL_MS + 10U) * 1000LL;
        poll_(ui, now_ms_());
        CHECK(ui->list_count == 2);
        CHECK(key_(ui, BUTTON_A));
        CHECK(ui->screen == SCR_DETAIL);
        for(int i = 0; i < s_dev_count; ++i)
            if(s_dev[i].addr[5] == ui->detail.addr[5]) s_dev[i].rssi = -41;
        g_fake_us += (int64_t)(LK_DETAIL_POLL_MS + 10U) * 1000LL;
        poll_(ui, now_ms_());
        CHECK(ui->detail.rssi == -41);
        CHECK(scan_stop_(ui));
        free_ui_(ui);
    }
    g_fake_us = saved;
}

/* TARGETS and SETTINGS by key, the empty list, and the hunt's keys. */
static void test_keys_(void)
{
    reset_fakes_();
    lk_ui_t *ui = new_ui_();
    ui->screen = SCR_TARGETS;
    CHECK(key_(ui, BUTTON_DOWN) && key_(ui, BUTTON_DOWN) && ui->tgt_sel == 2U);
    CHECK(key_(ui, BUTTON_A) && (ui->prefs.mask & LK_CAT_BIT(0)) == 0U && ui->prefs_dirty);
    CHECK(key_(ui, BUTTON_RIGHT) && (ui->prefs.mask & LK_CAT_BIT(0)) != 0U);
    CHECK(key_(ui, BUTTON_LEFT) && (ui->prefs.mask & LK_CAT_BIT(0)) == 0U);
    CHECK(key_(ui, BUTTON_UP) && key_(ui, BUTTON_A) && ui->prefs.mask == 0U);           /* CLEAR ALL */
    CHECK(key_(ui, BUTTON_UP) && key_(ui, BUTTON_A) && ui->prefs.mask == LK_CAT_MASK_ALL); /* SELECT ALL */
    CHECK(key_(ui, BUTTON_UP) && ui->tgt_sel == (uint8_t)(LK_CAT_COUNT + 1U));          /* wraps */
    CHECK(key_(ui, BUTTON_A) && (ui->prefs.mask & LK_CAT_BIT(LK_CAT_COUNT - 1U)) == 0U);
    int writes = s_nvs_writes;
    CHECK(key_(ui, BUTTON_B) && ui->screen == SCR_HUB && s_nvs_writes == writes + 1 && !ui->prefs_dirty);
    lk_prefs_t p;
    prefs_load_(&p);
    CHECK(p.mask == (LK_CAT_MASK_ALL & ~LK_CAT_BIT(LK_CAT_COUNT - 1U)));

    ui->screen = SCR_SETTINGS;
    uint8_t vol_row = 0;
    for(uint8_t i = 0; i < SET_COUNT; ++i)
        if(s_settings[i] == SET_VOLUME) vol_row = i;
    for(uint8_t i = 0; i < vol_row; ++i) CHECK(key_(ui, BUTTON_DOWN));
    const uint8_t vol = ui->prefs.volume;
    CHECK(key_(ui, BUTTON_RIGHT) && ui->prefs.volume == step_pct_(vol, 1));
    CHECK(key_(ui, BUTTON_LEFT) && ui->prefs.volume == vol);
    CHECK(key_(ui, BUTTON_A) && ui->prefs.volume == step_pct_(vol, 1) && s_fx.volume == ui->prefs.volume);
    writes = s_nvs_writes;
    CHECK(key_(ui, BUTTON_B) && ui->screen == SCR_HUB && s_nvs_writes == writes + 1);
    prefs_load_(&p);
    CHECK(p.volume == step_pct_(vol, 1));
    s_nvs_len = 0;

    /* A type with nothing listed says so. */
    scan_start_(ui, 0);
    ui->screen = SCR_CATEGORY;
    ui->cat = LK_CAT_TILE;
    ui->list_count = 0;
    static uint8_t shown[1024];
    draw_(ui, now_ms_());
    memcpy(shown, poom_arduboy_get_buffer(), sizeof(shown));
    poom_arduboy_clear();
    text_center_(28, "NOTHING HERE YET");
    CHECK(rows_equal_(shown, poom_arduboy_get_buffer(), HEADER_H + 1, FOOTER_Y - 2));
    ui->screen = SCR_LIVE;

    /* HUNT: A resets the peak, LEFT mutes, B goes back. */
    hunt_begin_(ui, true, NULL, LK_CAT_AXON);
    ui->hunt.have_peak = true;
    ui->hunt.peak = -40;
    CHECK(key_(ui, BUTTON_A) && !ui->hunt.have_peak && strcmp(ui->toast1, "PEAK RESET") == 0);
    const uint8_t sound = ui->prefs.sound;
    CHECK(key_(ui, BUTTON_LEFT) && ui->prefs.sound != sound && s_fx.sound == (ui->prefs.sound != 0U));
    CHECK(key_(ui, BUTTON_B) && ui->screen == SCR_LIVE && !ui->hunt.active);
    CHECK(scan_stop_(ui));
    free_ui_(ui);
}

/* A type hunt that moves to another member starts its readings afresh. */
static void test_hunt_handover_(void)
{
    reset_fakes_();
    lk_ui_t *ui = new_ui_();
    scan_start_(ui, 0);
    hunt_begin_(ui, true, NULL, LK_CAT_AIRTAG);
    const uint8_t a[6] = {0x58, 0x8E, 0x81, 0x4C, 0x20, 0x31};
    const uint8_t b[6] = {0x58, 0x8E, 0x81, 0x4C, 0x20, 0x32};
    memcpy(s_hunt.addr, a, 6);
    s_hunt.have_sample = true;
    s_hunt.age_ms = 100;
    for(int i = 0; i < 14; ++i)
    {
        s_hunt.rssi = (int8_t)(-84 + 3 * i);   /* walking toward A: -84 .. -45 */
        s_hunt.samples++;
        g_fake_us += 100000;
        hunt_poll_(ui, now_ms_());
    }
    CHECK(ui->hunt.have_peak && ui->hunt.peak >= -52 && ui->hunt.trend == 1);
    memcpy(s_hunt.addr, b, 6);                  /* A went quiet; B, far away, takes over */
    s_hunt.rssi = -85;
    s_hunt.samples++;
    hunt_poll_(ui, now_ms_());
    CHECK(ui->hunt.peak == -85 && ui->hunt.trend == 0 && ui->hunt.ema_x10 == -850);
    hunt_end_(ui);
    CHECK(scan_stop_(ui));
    free_ui_(ui);
}

int main(int argc, char **argv)
{
    s_out_dir = argc > 1 ? argv[1] : NULL;
    test_prefs_();
    test_settings_();
    test_layout_();
    test_fx_frames_();
    test_rows_and_alerts_();
    test_presets_();
    test_hunt_();
    test_input_();
    test_screens_();
    test_text_fit_();
    test_toast_rows_();
    test_detail_gone_();
    test_status_();
    test_long_uptime_ui_();
    test_keys_();
    test_hunt_handover_();
    test_stop_busy_();
    test_stop_hook_();
    test_lifecycle_();
    printf("LOOKOUT UI host test: %d checks, %d failures\n", s_checks, s_failures);
    return s_failures == 0 ? 0 : 1;
}
