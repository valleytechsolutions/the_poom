// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM
//
// BEAST > THREAT DETECT
//
// LOOKOUT recon: one row per detected device type with its count (types that
// were not seen never get a row), focused WATCH presets, TARGETS, SETTINGS
// and a fox hunt with an AXEOFF-style heartbeat. Every device type has its
// own RGB color/pattern and buzzer signature. Detection rules live in
// poom_lookout_sig.c (port of the MIT-era Dragon Detector / Quartermaster
// rules), radios in poom_lookout.c. See docs/LOOKOUT.md.
//
// Threads
//  - sbus button callback: queues the key only (never draws or blocks).
//  - "lookout_ui": screens, engine lifecycle and NVS.
//  - "lookout_fx": sole owner of the WS2812 strip and the buzzer, so the
//    blocking buzzer_tone() never stalls the screen.

#include "menu_lookout.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Arduboy2.h"
#include "bsp_pong.h"
#include "button_driver.h"
#include "buzzer.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "input_events.h"
#include "nvs.h"
#include "poom_ble_detector.h"
#include "poom_ble_gatt_client.h"
#include "poom_ble_scan.h"
#include "poom_ble_spam.h"
#include "poom_ble_tracker.h"
#include "poom_led_rainbow.h"
#include "poom_lookout.h"
#include "poom_sbus.h"
#include "ws2812.h"

static const char *TAG = "lookout_ui";

#define LK_RESUME_TOPIC    "poom/menu/resume"
#define LK_UI_STACK        (6144U)
#define LK_UI_PRIO         (4U)
#define LK_FX_STACK        (3072U)
#define LK_FX_PRIO         (4U)
#define LK_INPUT_DEPTH     (16U)
#define LK_FX_DEPTH        (6U)
#define LK_LIST_CAP        (48U)
#define LK_TICK_MS         (40U)
#define LK_DRAW_MS         (100U)
#define LK_POLL_MS         (200U)
#define LK_LIST_POLL_MS    (400U)
#define LK_DETAIL_POLL_MS  (300U)
#define LK_TOAST_MS        (2200U)
#define LK_FLASH_MS        (1600U)
#define LK_ALERT_GAP_MS    (1200U)
#define LK_REPEAT_MS       (120U)
#define LK_FX_FRAME_MS     (30U)
#define LK_FX_STOP_WAIT_MS (2500U)
#define LK_STOP_WAIT_MS    (15000U)
#define LK_PRESENCE_MS     (10000U)
#define LK_LED_COUNT       (PIN_NUM_LEDS)
#define LK_NVS_NS          "lookout"
#define LK_NVS_KEY         "prefs"
#define LK_PREFS_VERSION   (1U)
#define LK_INHERIT         (0xFFU)
#define LK_CAT_BIT(c)      (1UL << (c))

enum
{
    HEADER_H = 11,
    ROW_Y0 = 13,
    ROW_STEP = 9,
    ROWS = 5,          /* full lists */
    HINT_ROWS = 4,     /* lists with a hint line */
    HINT_Y = 50,
    FOOTER_Y = 57,
    LIST_W = 124,      /* selection bar width, leaves room for the scrollbar */
};

/* ======================================================================== */
/* Modes, settings, styles                                                  */
/* ======================================================================== */

typedef struct
{
    const char *title;  /* hub label and screen header */
    const char *hint;   /* tiny-font hub hint, NULL = computed */
    uint32_t mask;      /* 0 = use TARGETS */
    uint8_t min_conf;   /* LK_INHERIT = SETTINGS value */
    uint8_t radios;     /* LK_INHERIT = SETTINGS value */
} lk_mode_t;

/* The WATCH presets mirror single-purpose tools (Flock-You, AXEOFF): they
 * count every graded match, weak ones included. Trackers stay at MEDIUM so
 * ordinary Apple accessories are not counted as AirTags. */
static const lk_mode_t s_modes[] = {
    {"LOOKOUT", NULL, 0U, LK_INHERIT, LK_INHERIT},
    {"FLOCK WATCH", "FLOCK/ALPR CAMERAS AND RAVEN",
     LK_CAT_BIT(LK_CAT_FLOCK) | LK_CAT_BIT(LK_CAT_ALPR) | LK_CAT_BIT(LK_CAT_RAVEN), LK_CONF_WEAK, LK_INHERIT},
    {"AXON WATCH", "AXON BODY CAMERAS", LK_CAT_BIT(LK_CAT_AXON), LK_CONF_WEAK, LK_INHERIT},
    {"TRACKER WATCH", "AIRTAG/SMARTTAG/TILE/GOOGLE",
     LK_CAT_BIT(LK_CAT_AIRTAG) | LK_CAT_BIT(LK_CAT_SMARTTAG) | LK_CAT_BIT(LK_CAT_TILE) | LK_CAT_BIT(LK_CAT_GOOGLE),
     LK_CONF_MEDIUM, LK_RADIOS_BLE},
    {"DRONE WATCH", "REMOTE ID AND DRONE MAKERS", LK_CAT_BIT(LK_CAT_DRONE), LK_CONF_WEAK, LK_INHERIT},
    {"GLASSES WATCH", "META AND CAMERA GLASSES", LK_CAT_BIT(LK_CAT_GLASSES), LK_CONF_WEAK, LK_RADIOS_BLE},
};
#define LK_MODE_COUNT ((uint8_t)(sizeof(s_modes) / sizeof(s_modes[0])))
#define HUB_TARGETS   (LK_MODE_COUNT)
#define HUB_SETTINGS  ((uint8_t)(LK_MODE_COUNT + 1U))
#define HUB_COUNT     ((uint8_t)(LK_MODE_COUNT + 2U))

typedef enum
{
    SET_RADIOS = 0,
    SET_5GHZ,
    SET_BLESCAN,
    SET_MINCONF,
    SET_SOUND,
    SET_LEDS,
    SET_HEARTBEAT,
    SET_VOLUME,
    SET_BRIGHT,
    SET_SDLOG,
} lk_setting_t;

static const uint8_t s_settings[] = {
    SET_RADIOS,
#if CONFIG_IDF_TARGET_ESP32C5
    SET_5GHZ,
#endif
    SET_BLESCAN, SET_MINCONF, SET_SOUND, SET_LEDS, SET_HEARTBEAT, SET_VOLUME, SET_BRIGHT, SET_SDLOG,
};
#define SET_COUNT ((uint8_t)(sizeof(s_settings) / sizeof(s_settings[0])))

typedef struct
{
    uint8_t version;
    uint8_t size;
    uint8_t min_conf;
    uint8_t radios;
    uint32_t mask;
    uint8_t wifi_5ghz;
    uint8_t ble_active;
    uint8_t sd_log;
    uint8_t sound;
    uint8_t leds;
    uint8_t heartbeat;
    uint8_t volume;  /* 20..100, step 20 */
    uint8_t bright;  /* 20..100, step 20 */
} lk_prefs_t;

/* LED frame: high nibble = shape, low nibble = argument. */
enum
{
    FR_OFF = 0x00,
    FR_ALL = 0x10,
    FR_DIM = 0x20,
    FR_LEFT = 0x30,   /* first LEDs in the main color */
    FR_RIGHT = 0x40,  /* last LEDs in the second color */
    FR_WIPE = 0x50,   /* first <arg> LEDs */
    FR_DOT = 0x60,    /* LED <arg> with a soft trail */
    FR_QUAD = 0x70,   /* four-color bands */
    FR_MID = 0x80,    /* LEDs within <arg> of the center */
};

typedef struct
{
    uint16_t hz;     /* 0 = rest */
    uint16_t ms;
    uint8_t frame;
} lk_beat_t;

typedef struct
{
    uint8_t rgb[3];
    uint8_t alt[3];
    const lk_beat_t *beats;
    uint8_t beat_count;
} lk_style_t;

#define LK_BEATS(a) (a), (uint8_t)(sizeof(a) / sizeof((a)[0]))

/* One signature per type: the LEDs change on every note so light and sound
 * stay in step. */
static const lk_beat_t s_b_flock[] = {   /* two-tone alarm + strobe */
    {1800, 80, FR_ALL}, {0, 50, FR_OFF}, {1200, 80, FR_ALL}, {0, 50, FR_OFF},
    {1800, 80, FR_ALL}, {0, 50, FR_OFF}, {1200, 80, FR_ALL}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_alpr[] = {    /* double flash, low tail */
    {1500, 90, FR_ALL}, {0, 60, FR_OFF}, {1500, 90, FR_ALL}, {0, 60, FR_OFF}, {1000, 160, FR_DIM}, {0, 140, FR_OFF}};
static const lk_beat_t s_b_raven[] = {   /* ripple out from the center */
    {700, 110, FR_MID | 1}, {900, 110, FR_MID | 2}, {1100, 110, FR_MID | 3}, {0, 60, FR_MID | 4},
    {1100, 120, FR_ALL}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_axon[] = {    /* AXEOFF-style arpeggio, police alternate */
    {1047, 70, FR_LEFT}, {1319, 70, FR_RIGHT}, {1568, 70, FR_LEFT}, {2093, 100, FR_RIGHT}, {0, 60, FR_OFF},
    {1568, 70, FR_LEFT}, {2093, 140, FR_RIGHT}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_ring[] = {    /* doorbell ding-dong */
    {1319, 220, FR_ALL}, {988, 320, FR_DIM}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_camera[] = {  /* flash + shutter click */
    {3000, 25, FR_ALL}, {0, 60, FR_DIM}, {2500, 25, FR_OFF}, {0, 140, FR_OFF}};
static const lk_beat_t s_b_glasses[] = { /* wipe across, chirp */
    {1568, 60, FR_WIPE | 3}, {0, 40, FR_WIPE | 6}, {1568, 60, FR_WIPE | 9}, {0, 80, FR_OFF},
    {2093, 90, FR_ALL}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_drone[] = {   /* rising buzz, spinning dot */
    {600, 60, FR_DOT | 0}, {700, 60, FR_DOT | 2}, {800, 60, FR_DOT | 4}, {900, 60, FR_DOT | 6},
    {1000, 60, FR_DOT | 8}, {1200, 60, FR_DOT | 6}, {1400, 60, FR_DOT | 4}, {1600, 60, FR_DOT | 2},
    {1800, 80, FR_ALL}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_airtag[] = {  /* soft double chirp */
    {2637, 50, FR_DIM}, {0, 60, FR_OFF}, {2637, 50, FR_DIM}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_smarttag[] = {
    {2349, 60, FR_DIM}, {0, 50, FR_OFF}, {2794, 60, FR_ALL}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_tile[] = {
    {2093, 60, FR_ALL}, {2637, 60, FR_DIM}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_google[] = {
    {1760, 70, FR_QUAD}, {0, 40, FR_OFF}, {2217, 70, FR_QUAD}, {0, 40, FR_OFF}, {2637, 90, FR_QUAD}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_flipper[] = { /* 8-bit blips */
    {1047, 50, FR_DOT | 1}, {1319, 50, FR_DOT | 3}, {1568, 50, FR_DOT | 5}, {2093, 50, FR_DOT | 7},
    {1568, 50, FR_DOT | 5}, {2093, 90, FR_ALL}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_hacktool[] = { /* glitch */
    {300, 40, FR_ALL}, {0, 30, FR_OFF}, {2500, 30, FR_MID | 2}, {300, 40, FR_ALL}, {0, 30, FR_OFF},
    {2500, 30, FR_MID | 4}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_skimmer[] = { /* low warning buzz */
    {440, 150, FR_ALL}, {0, 80, FR_OFF}, {440, 150, FR_ALL}, {0, 160, FR_OFF}};
static const lk_beat_t s_b_ibeacon[] = { /* single tick */
    {3000, 15, FR_DIM}, {0, 140, FR_OFF}};
static const lk_beat_t s_b_watch[] = {   /* SD watch list: triple high */
    {2637, 70, FR_ALL}, {0, 50, FR_OFF}, {2637, 70, FR_ALL}, {0, 50, FR_OFF}, {3136, 120, FR_ALL}, {0, 160, FR_OFF}};

static const lk_style_t s_styles[LK_CAT_COUNT] = {
    [LK_CAT_FLOCK]    = {{255, 0, 0},     {255, 0, 0},   LK_BEATS(s_b_flock)},
    [LK_CAT_ALPR]     = {{255, 60, 0},    {255, 60, 0},  LK_BEATS(s_b_alpr)},
    [LK_CAT_RAVEN]    = {{140, 0, 255},   {140, 0, 255}, LK_BEATS(s_b_raven)},
    [LK_CAT_AXON]     = {{0, 40, 255},    {255, 0, 0},   LK_BEATS(s_b_axon)},
    [LK_CAT_RING]     = {{0, 180, 255},   {0, 180, 255}, LK_BEATS(s_b_ring)},
    [LK_CAT_CAMERA]   = {{255, 255, 255}, {255, 255, 255}, LK_BEATS(s_b_camera)},
    [LK_CAT_GLASSES]  = {{255, 30, 100},  {255, 30, 100}, LK_BEATS(s_b_glasses)},
    [LK_CAT_DRONE]    = {{0, 255, 0},     {0, 255, 0},   LK_BEATS(s_b_drone)},
    [LK_CAT_AIRTAG]   = {{180, 180, 255}, {180, 180, 255}, LK_BEATS(s_b_airtag)},
    [LK_CAT_SMARTTAG] = {{70, 0, 255},    {70, 0, 255},  LK_BEATS(s_b_smarttag)},
    [LK_CAT_TILE]     = {{0, 255, 160},   {0, 255, 160}, LK_BEATS(s_b_tile)},
    [LK_CAT_GOOGLE]   = {{66, 133, 244},  {66, 133, 244}, LK_BEATS(s_b_google)},
    [LK_CAT_FLIPPER]  = {{255, 130, 0},   {255, 130, 0}, LK_BEATS(s_b_flipper)},
    [LK_CAT_HACKTOOL] = {{140, 255, 0},   {140, 255, 0}, LK_BEATS(s_b_hacktool)},
    [LK_CAT_SKIMMER]  = {{255, 230, 0},   {255, 230, 0}, LK_BEATS(s_b_skimmer)},
    [LK_CAT_IBEACON]  = {{0, 50, 140},    {0, 50, 140},  LK_BEATS(s_b_ibeacon)},
    [LK_CAT_WATCH]    = {{255, 0, 255},   {255, 0, 255}, LK_BEATS(s_b_watch)},
};

static const lk_beat_t s_b_lost[] = {{784, 90, FR_DIM}, {659, 90, FR_OFF}, {523, 140, FR_DIM}, {0, 120, FR_OFF}};
static const lk_beat_t s_b_found[] = {{523, 60, FR_DIM}, {784, 90, FR_ALL}, {0, 80, FR_OFF}};
static const lk_beat_t s_b_presence[] = {{1000, 25, FR_DIM}, {0, 70, FR_OFF}, {1000, 25, FR_DIM}, {0, 40, FR_OFF}};
static const lk_beat_t s_b_preview_sound[] = {{2093, 60, FR_OFF}};
static const lk_beat_t s_b_preview_led[] = {{0, 350, FR_ALL}, {0, 10, FR_OFF}};

/* FX request codes: 0..LK_CAT_COUNT-1 = new-detection signature. */
enum
{
    FX_PRESENCE = 0x40,  /* | category */
    FX_LOST = 0x80,
    FX_FOUND,
    FX_PREVIEW_SOUND,
    FX_PREVIEW_LED,
};

/* 8x8 row icons, row-major, MSB = leftmost pixel. */
static const uint8_t s_icons[LK_CAT_COUNT][8] = {
    [LK_CAT_FLOCK] = {0xFE, 0x83, 0xFE, 0x10, 0x10, 0x10, 0x38, 0x00},
    [LK_CAT_ALPR] = {0x00, 0xFF, 0x81, 0xAD, 0x81, 0xFF, 0x00, 0x00},
    [LK_CAT_RAVEN] = {0x18, 0x3C, 0x3C, 0xBD, 0x99, 0x42, 0x3C, 0x18},
    [LK_CAT_AXON] = {0xFF, 0x81, 0xBD, 0xBD, 0x5A, 0x24, 0x18, 0x00},
    [LK_CAT_RING] = {0x78, 0x84, 0xB4, 0xB4, 0x84, 0xB4, 0x78, 0x00},
    [LK_CAT_CAMERA] = {0x30, 0xFF, 0x99, 0xA5, 0xA5, 0x99, 0xFF, 0x00},
    [LK_CAT_GLASSES] = {0x00, 0x81, 0x81, 0xE7, 0xBD, 0xE7, 0x00, 0x00},
    [LK_CAT_DRONE] = {0xC3, 0xC3, 0x24, 0x18, 0x18, 0x24, 0xC3, 0xC3},
    [LK_CAT_AIRTAG] = {0x3C, 0x42, 0x99, 0xA5, 0xA5, 0x99, 0x42, 0x3C},
    [LK_CAT_SMARTTAG] = {0x30, 0x48, 0xB4, 0x84, 0x84, 0x84, 0x78, 0x00},
    [LK_CAT_TILE] = {0xFF, 0x83, 0x83, 0x81, 0x81, 0x81, 0xFF, 0x00},
    [LK_CAT_GOOGLE] = {0x3C, 0x42, 0x80, 0x8F, 0x81, 0x42, 0x3C, 0x00},
    [LK_CAT_FLIPPER] = {0x04, 0x0C, 0x3E, 0x7F, 0xFF, 0x83, 0x01, 0x00},
    [LK_CAT_HACKTOOL] = {0x7E, 0xFF, 0x99, 0x99, 0xFF, 0x66, 0x5A, 0x00},
    [LK_CAT_SKIMMER] = {0x00, 0xFF, 0x81, 0xFF, 0x81, 0xB9, 0xFF, 0x00},
    [LK_CAT_IBEACON] = {0x42, 0x99, 0xA5, 0xA5, 0x18, 0x18, 0x18, 0x3C},
    [LK_CAT_WATCH] = {0x10, 0x10, 0xFE, 0x7C, 0x38, 0x6C, 0x82, 0x00},
};

/* Radar sweep: cos(k * 22.5 deg) * 13. */
static const int8_t s_cos16[16] = {13, 12, 9, 5, 0, -5, -9, -12, -13, -12, -9, -5, 0, 5, 9, 12};

/* ======================================================================== */
/* Session                                                                  */
/* ======================================================================== */

typedef enum
{
    SCR_HUB = 0,
    SCR_LIVE,
    SCR_CATEGORY,
    SCR_DETAIL,
    SCR_HUNT,
    SCR_TARGETS,
    SCR_SETTINGS,
} lk_screen_t;

typedef struct
{
    uint8_t button;
} lk_key_t;

typedef struct
{
    bool active;
    bool by_category;
    bool seen;          /* acquired at least once */
    bool lost;
    bool have_ema;
    bool have_peak;
    uint8_t transport;
    uint8_t category;
    uint8_t addr[6];
    char label[22];     /* device: name or MAC; category: current member */
    bool label_named;   /* category hunt: label holds the member's name */
    uint32_t label_ms;  /* category hunt: last name lookup */
    int16_t ema_x10;    /* smoothed RSSI, 0.1 dB */
    int8_t peak;
    int8_t trend;       /* +1 closer, -1 farther */
    int16_t trend_ref;
    uint32_t trend_ms;
    uint32_t samples;
    uint16_t prox;      /* 0..1000 */
    uint8_t channel;
    uint32_t age_ms;
    lk_screen_t back;
} lk_hunt_ui_t;

/* A job that runs every `period` ms, or at once when forced. All UI timers
 * are "time since" values, so none of them misfires when the millisecond
 * uptime passes 2^31 or wraps after 49.7 days; nothing uses 0 as "now". */
typedef struct
{
    uint32_t last_ms;
    bool force;
} lk_every_t;

typedef struct
{
    QueueHandle_t input;
    bool subscribed;
    bool fx_running;
    bool strip_ok;
    bool rainbow_was_running;
    lk_prefs_t prefs;
    bool prefs_dirty;

    lk_screen_t screen;
    bool scanning;
    uint8_t mode;
    uint8_t hub_sel, hub_scroll;
    uint8_t live_sel, live_scroll;
    uint8_t cat;
    uint8_t cat_sel, cat_scroll;
    uint8_t sel_transport;
    uint8_t sel_addr[6];
    bool sel_valid;
    lk_device_t detail;
    bool detail_found;
    uint8_t tgt_sel, tgt_scroll;
    uint8_t set_sel, set_scroll;

    uint16_t counts[LK_CAT_COUNT];
    uint32_t live_mask;
    uint32_t total;
    uint8_t rows[LK_CAT_COUNT];
    uint8_t row_count;
    lk_device_t *list;
    int list_count;
    lk_stats_t stats;
    uint8_t types_scanned;

    uint32_t flash_mask;     /* rows flashing for a new device */
    uint32_t flash_ms[LK_CAT_COUNT];
    uint32_t cat_alert_ms[LK_CAT_COUNT];
    uint32_t alerted_mask;
    uint32_t pending_mask;   /* types waiting for their alert, best first */
    uint32_t last_alert_ms;
    bool any_alert;
    lk_event_t last_ev[LK_CAT_COUNT];
    char toast1[22];
    char toast2[33];
    bool toast_on;
    uint32_t toast_ms;
    bool log_warned;         /* "SD LOG STOPPED" shown for this scan */

    lk_hunt_ui_t hunt;

    lk_every_t poll;         /* counts and stats */
    lk_every_t list_poll;    /* SCR_CATEGORY device list */
    lk_every_t detail_poll;  /* SCR_DETAIL device */
    uint32_t drawn_ms;
    bool redraw;
    uint8_t anim;
} lk_ui_t;

static portMUX_TYPE s_input_lock = portMUX_INITIALIZER_UNLOCKED;
static QueueHandle_t s_input_queue;     /* s_input_lock */
static lk_ui_t *s_ui;                   /* s_input_lock */
static volatile bool s_ui_stop;
static uint32_t s_last_repeat_ms;       /* sbus dispatch context only */
static const char s_subscriber[] = "menu_lookout";

/* ---- FX shared state ---------------------------------------------------- */
typedef struct
{
    bool sound;
    bool leds;
    bool heartbeat;
    uint8_t volume;
    uint8_t bright;
    bool scanning;
    uint8_t live[LK_LED_COUNT];
    uint8_t live_count;
    uint8_t presence;   /* LK_CAT_NONE when nothing to heartbeat for */
    bool hunt;
    bool hunt_lost;
    uint8_t hunt_cat;
    uint16_t prox;      /* 0..1000 */
} lk_fx_state_t;

static portMUX_TYPE s_fx_lock = portMUX_INITIALIZER_UNLOCKED;
static lk_fx_state_t s_fx;              /* s_fx_lock */
static QueueHandle_t s_fx_queue;
static volatile bool s_fx_stop;
static volatile bool s_fx_done;
static ws2812_strip_t s_strip;
static bool s_fx_strip_ok;              /* fx task only after start */
static uint8_t s_pix[LK_LED_COUNT][3];
static uint8_t s_shown[LK_LED_COUNT][3];
static bool s_shown_valid;
static uint8_t s_fx_bright_applied;
static uint8_t s_fx_volume_applied;

static uint32_t now_ms_(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000LL);
}

static bool every_due_(lk_every_t *t, uint32_t now, uint32_t period)
{
    if(!t->force && (uint32_t)(now - t->last_ms) < period) return false;
    t->force = false;
    t->last_ms = now;
    return true;
}

static void publish_resume_(void)
{
    const uint8_t token = 1U;
    (void)poom_sbus_publish(LK_RESUME_TOPIC, &token, sizeof(token), 0);
}

static void *alloc_psram_(size_t size)
{
    void *p = heap_caps_calloc(1, size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if(p == NULL) p = calloc(1, size);
    return p;
}

/* ======================================================================== */
/* Preferences (NVS)                                                        */
/* ======================================================================== */

static void prefs_defaults_(lk_prefs_t *p)
{
    memset(p, 0, sizeof(*p));
    p->version = LK_PREFS_VERSION;
    p->size = (uint8_t)sizeof(*p);
    p->mask = LK_CAT_MASK_ALL;
    p->min_conf = LK_CONF_MEDIUM;
    p->radios = LK_RADIOS_BOTH;
#if CONFIG_IDF_TARGET_ESP32C5
    p->wifi_5ghz = 1U;
#endif
    p->ble_active = 0U;
    p->sd_log = 0U;
    p->sound = 1U;
    p->leds = 1U;
    p->heartbeat = 1U;
    p->volume = 60U;
    p->bright = 60U;
}

static bool prefs_valid_(const lk_prefs_t *p)
{
    return p->version == LK_PREFS_VERSION && p->size == sizeof(*p) &&
           (p->mask & ~LK_CAT_MASK_ALL) == 0U &&
           p->min_conf >= LK_CONF_WEAK && p->min_conf <= LK_CONF_STRONG &&
           p->radios < LK_RADIOS_COUNT &&
           p->wifi_5ghz <= 1U && p->ble_active <= 1U && p->sd_log <= 1U &&
           p->sound <= 1U && p->leds <= 1U && p->heartbeat <= 1U &&
           p->volume >= 20U && p->volume <= 100U && (p->volume % 20U) == 0U &&
           p->bright >= 20U && p->bright <= 100U && (p->bright % 20U) == 0U;
}

static void prefs_load_(lk_prefs_t *p)
{
    prefs_defaults_(p);
    nvs_handle_t h;
    if(nvs_open(LK_NVS_NS, NVS_READONLY, &h) != ESP_OK) return;
    lk_prefs_t stored;
    size_t len = sizeof(stored);
    if(nvs_get_blob(h, LK_NVS_KEY, &stored, &len) == ESP_OK && len == sizeof(stored) && prefs_valid_(&stored))
    {
#if !CONFIG_IDF_TARGET_ESP32C5
        stored.wifi_5ghz = 0U;
#endif
        *p = stored;
    }
    nvs_close(h);
}

static void prefs_save_(lk_ui_t *ui)
{
    if(!ui->prefs_dirty) return;
    nvs_handle_t h;
    esp_err_t err = nvs_open(LK_NVS_NS, NVS_READWRITE, &h);
    if(err == ESP_OK)
    {
        err = nvs_set_blob(h, LK_NVS_KEY, &ui->prefs, sizeof(ui->prefs));
        if(err == ESP_OK) err = nvs_commit(h);
        nvs_close(h);
    }
    if(err != ESP_OK) ESP_LOGW(TAG, "settings not saved: %s", esp_err_to_name(err));
    else ui->prefs_dirty = false;
}

static uint8_t mask_count_(uint32_t mask)
{
    uint8_t n = 0;
    for(uint8_t c = 0; c < LK_CAT_COUNT; ++c) n = (uint8_t)(n + ((mask >> c) & 1U));
    return n;
}

/* ======================================================================== */
/* FX task: LEDs + buzzer                                                   */
/* ======================================================================== */

static void fx_state_get_(lk_fx_state_t *out)
{
    portENTER_CRITICAL(&s_fx_lock);
    *out = s_fx;
    portEXIT_CRITICAL(&s_fx_lock);
}

static void fx_clear_(void)
{
    memset(s_pix, 0, sizeof(s_pix));
}

static void fx_set_(int idx, const uint8_t rgb[3], uint8_t div)
{
    if(idx < 0 || idx >= (int)LK_LED_COUNT || div == 0U) return;
    s_pix[idx][0] = (uint8_t)(rgb[0] / div);
    s_pix[idx][1] = (uint8_t)(rgb[1] / div);
    s_pix[idx][2] = (uint8_t)(rgb[2] / div);
}

static void fx_show_(void)
{
    if(!s_fx_strip_ok) return;
    if(s_shown_valid && memcmp(s_pix, s_shown, sizeof(s_pix)) == 0) return;
    for(int i = 0; i < (int)LK_LED_COUNT; ++i) ws2812_set_pixel(&s_strip, i, s_pix[i][0], s_pix[i][1], s_pix[i][2], 0);
    if(ws2812_show(&s_strip) == ESP_OK)
    {
        memcpy(s_shown, s_pix, sizeof(s_pix));
        s_shown_valid = true;
    }
}

static void fx_frame_(uint8_t frame, const uint8_t rgb[3], const uint8_t alt[3])
{
    static const uint8_t quad[4][3] = {{66, 133, 244}, {219, 68, 55}, {244, 180, 0}, {15, 157, 88}};
    const uint8_t arg = (uint8_t)(frame & 0x0FU);
    const int mid = (int)LK_LED_COUNT / 2;
    fx_clear_();
    switch(frame & 0xF0U)
    {
        case FR_ALL:
            for(int i = 0; i < (int)LK_LED_COUNT; ++i) fx_set_(i, rgb, 1U);
            break;
        case FR_DIM:
            for(int i = 0; i < (int)LK_LED_COUNT; ++i) fx_set_(i, rgb, 3U);
            break;
        case FR_LEFT:
            for(int i = 0; i < mid; ++i) fx_set_(i, rgb, 1U);
            break;
        case FR_RIGHT:
            for(int i = mid + 1; i < (int)LK_LED_COUNT; ++i) fx_set_(i, alt, 1U);
            break;
        case FR_WIPE:
            for(int i = 0; i < (int)arg && i < (int)LK_LED_COUNT; ++i) fx_set_(i, rgb, 1U);
            break;
        case FR_DOT:
            fx_set_((int)arg - 1, rgb, 4U);
            fx_set_((int)arg + 1, rgb, 4U);
            fx_set_((int)arg, rgb, 1U);
            break;
        case FR_QUAD:
            for(int i = 0; i < (int)LK_LED_COUNT; ++i) fx_set_(i, quad[(i * 4) / (int)LK_LED_COUNT], 1U);
            break;
        case FR_MID:
            for(int i = 0; i < (int)LK_LED_COUNT; ++i)
            {
                const int d = i > mid ? i - mid : mid - i;
                if(d < (int)arg) fx_set_(i, rgb, 1U);
            }
            break;
        default:
            break;
    }
}

static void fx_apply_levels_(const lk_fx_state_t *st)
{
    if(s_fx_strip_ok && st->bright != s_fx_bright_applied)
    {
        s_fx_bright_applied = st->bright;
        ws2812_set_brightness(&s_strip, (uint8_t)(st->bright * 2U));
        s_shown_valid = false;
    }
    if(st->volume != s_fx_volume_applied)
    {
        s_fx_volume_applied = st->volume;
        buzzer_set_volume(st->volume);
    }
}

static void fx_play_(const lk_beat_t *beats, size_t count, const uint8_t rgb[3], const uint8_t alt[3],
                     const lk_fx_state_t *st)
{
    for(size_t i = 0; i < count && !s_fx_stop; ++i)
    {
        if(st->leds)
        {
            fx_frame_(beats[i].frame, rgb, alt);
            fx_show_();
        }
        if(st->sound && beats[i].hz != 0U) buzzer_tone(beats[i].hz, beats[i].ms);
        else vTaskDelay(pdMS_TO_TICKS(beats[i].ms));
    }
}

static void fx_play_code_(uint8_t code, const lk_fx_state_t *st)
{
    static const uint8_t white[3] = {255, 255, 255};
    if(code < LK_CAT_COUNT)
    {
        const lk_style_t *s = &s_styles[code];
        fx_play_(s->beats, s->beat_count, s->rgb, s->alt, st);
        return;
    }
    if((code & 0xC0U) == FX_PRESENCE && (code & 0x3FU) < LK_CAT_COUNT)
    {
        const lk_style_t *s = &s_styles[code & 0x3FU];
        fx_play_(s_b_presence, sizeof(s_b_presence) / sizeof(s_b_presence[0]), s->rgb, s->alt, st);
        return;
    }
    const uint8_t *rgb = st->hunt_cat < LK_CAT_COUNT ? s_styles[st->hunt_cat].rgb : white;
    switch(code)
    {
        case FX_LOST:
            fx_play_(s_b_lost, sizeof(s_b_lost) / sizeof(s_b_lost[0]), rgb, rgb, st);
            break;
        case FX_FOUND:
            fx_play_(s_b_found, sizeof(s_b_found) / sizeof(s_b_found[0]), rgb, rgb, st);
            break;
        case FX_PREVIEW_SOUND:
        {
            lk_fx_state_t one = *st;
            one.leds = false;
            one.sound = true;
            fx_play_(s_b_preview_sound, 1U, white, white, &one);
            break;
        }
        case FX_PREVIEW_LED:
        {
            lk_fx_state_t one = *st;
            one.leds = true;
            one.sound = false;
            fx_play_(s_b_preview_led, 2U, white, white, &one);
            break;
        }
        default:
            break;
    }
}

/* Resting LED state while scanning: one LED per live device type in its own
 * color (breathing), or a dim sweep while nothing is live. */
static void fx_ambient_(const lk_fx_state_t *st, uint32_t now)
{
    fx_clear_();
    if(st->leds && st->live_count > 0U)
    {
        const uint32_t ph = now % 2400U;
        const uint32_t tri = ph < 1200U ? ph : 2400U - ph;   /* 0..1200 */
        const uint32_t level = 90U + (tri * 165U) / 1200U;     /* 90..255 */
        for(uint8_t i = 0; i < st->live_count && i < LK_LED_COUNT; ++i)
        {
            const uint8_t *rgb = s_styles[st->live[i]].rgb;
            const uint8_t c[3] = {(uint8_t)((rgb[0] * level) / 765U), (uint8_t)((rgb[1] * level) / 765U),
                                  (uint8_t)((rgb[2] * level) / 765U)};
            fx_set_(i, c, 1U);
        }
    }
    else if(st->leds && st->scanning)
    {
        static const uint8_t sweep[3] = {0, 40, 60};
        const uint32_t step = (now / 110U) % (2U * (LK_LED_COUNT - 1U));
        const int pos = (int)(step < LK_LED_COUNT ? step : 2U * (LK_LED_COUNT - 1U) - step);
        fx_set_(pos, sweep, 1U);
        fx_set_(pos - 1, sweep, 4U);
        fx_set_(pos + 1, sweep, 4U);
    }
    fx_show_();
}

/* Fox hunt: LED bar in the target's color (more LEDs = closer) and an
 * AXEOFF-style lub-dub that speeds up from 2000 ms to 250 ms. */
static void fx_hunt_(const lk_fx_state_t *st, uint32_t now, uint32_t *beat_ms, uint32_t *beat_gap)
{
    const uint8_t cat = st->hunt_cat < LK_CAT_COUNT ? st->hunt_cat : LK_CAT_FLOCK;
    const uint8_t *rgb = s_styles[cat].rgb;
    fx_clear_();
    if(st->hunt_lost)
    {
        if(st->leds)
        {
            const uint32_t step = (now / 160U) % LK_LED_COUNT;
            fx_set_((int)step, rgb, 6U);
        }
        fx_show_();
        *beat_ms = now;
        *beat_gap = 400U;   /* first beat 400 ms after the target is back */
        return;
    }
    const uint16_t prox = st->prox > 1000U ? 1000U : st->prox;
    const int lit = 1 + (int)((prox * (LK_LED_COUNT - 1U)) / 1000U);
    if(st->leds)
    {
        for(int i = 0; i < lit; ++i) fx_set_(i, rgb, 3U);
    }
    fx_show_();
    if((uint32_t)(now - *beat_ms) < *beat_gap) return;
    *beat_ms = now;
    *beat_gap = 2000U - (uint32_t)((prox * 1750U) / 1000U);
    const uint32_t lub = 600U + (prox * 600U) / 1000U;
    const uint32_t dub = (lub * 3U) / 4U;
    for(int beat = 0; beat < 2 && !s_fx_stop; ++beat)
    {
        if(st->leds)
        {
            for(int i = 0; i < lit; ++i) fx_set_(i, rgb, 1U);
            fx_show_();
        }
        if(st->sound) buzzer_tone(beat == 0 ? lub : dub, 40U);
        else vTaskDelay(pdMS_TO_TICKS(40));
        if(st->leds)
        {
            for(int i = 0; i < lit; ++i) fx_set_(i, rgb, 3U);
            fx_show_();
        }
        if(beat == 0) vTaskDelay(pdMS_TO_TICKS(90));
    }
}

static void fx_task_(void *arg)
{
    (void)arg;
    uint32_t presence_ms = now_ms_();
    uint32_t beat_ms = presence_ms;
    uint32_t beat_gap = 0U;   /* a hunt beats at once */
    while(!s_fx_stop)
    {
        uint8_t code;
        const bool got = xQueueReceive(s_fx_queue, &code, pdMS_TO_TICKS(LK_FX_FRAME_MS)) == pdTRUE;
        lk_fx_state_t st;
        fx_state_get_(&st);
        fx_apply_levels_(&st);
        if(got)
        {
            fx_play_code_(code, &st);
            continue;
        }
        const uint32_t now = now_ms_();
        if(st.hunt)
        {
            fx_hunt_(&st, now, &beat_ms, &beat_gap);
            presence_ms = now;
            continue;
        }
        beat_ms = now;
        beat_gap = 0U;
        fx_ambient_(&st, now);
        if(st.presence >= LK_CAT_COUNT || !st.heartbeat || (!st.sound && !st.leds))
        {
            presence_ms = now;
        }
        else if((uint32_t)(now - presence_ms) >= LK_PRESENCE_MS)
        {
            /* Flock-You style: a soft blip while the device stays in range. */
            presence_ms = now;
            fx_play_code_((uint8_t)(FX_PRESENCE | st.presence), &st);
        }
    }
    buzzer_tone(0U, 0U);
    fx_clear_();
    s_shown_valid = false;
    fx_show_();
    s_fx_done = true;
    vTaskDelete(NULL);
}

/* ---- FX control from the UI task ---------------------------------------- */

static void fx_send_(const lk_ui_t *ui, uint8_t code)
{
    if(ui->fx_running && s_fx_queue != NULL) (void)xQueueSend(s_fx_queue, &code, 0);
}

static void fx_apply_prefs_(const lk_prefs_t *p)
{
    portENTER_CRITICAL(&s_fx_lock);
    s_fx.sound = p->sound != 0U;
    s_fx.leds = p->leds != 0U;
    s_fx.heartbeat = p->heartbeat != 0U;
    s_fx.volume = p->volume;
    s_fx.bright = p->bright;
    portEXIT_CRITICAL(&s_fx_lock);
}

static void fx_set_scan_(bool scanning)
{
    portENTER_CRITICAL(&s_fx_lock);
    s_fx.scanning = scanning;
    s_fx.live_count = 0;
    s_fx.presence = LK_CAT_NONE;
    s_fx.hunt = false;
    s_fx.hunt_lost = false;
    portEXIT_CRITICAL(&s_fx_lock);
}

static void fx_set_live_(const uint8_t *cats, uint8_t count, uint8_t presence)
{
    portENTER_CRITICAL(&s_fx_lock);
    s_fx.live_count = count > LK_LED_COUNT ? LK_LED_COUNT : count;
    memcpy(s_fx.live, cats, s_fx.live_count);
    s_fx.presence = presence;
    portEXIT_CRITICAL(&s_fx_lock);
}

static void fx_set_hunt_(bool on, uint8_t category, bool lost, uint16_t prox)
{
    portENTER_CRITICAL(&s_fx_lock);
    s_fx.hunt = on;
    s_fx.hunt_cat = category;
    s_fx.hunt_lost = lost;
    s_fx.prox = prox;
    portEXIT_CRITICAL(&s_fx_lock);
}

static void fx_start_(lk_ui_t *ui)
{
    buzzer_init(PIN_NUM_BUZZER);
    ui->rainbow_was_running = poom_led_rainbow_deinit();
    ui->strip_ok = ws2812_init(&s_strip, PIN_NUM_WS2812, LK_LED_COUNT, false, 10 * 1000 * 1000) == ESP_OK;
    s_fx_strip_ok = ui->strip_ok;
    s_shown_valid = false;
    s_fx_bright_applied = 0;
    s_fx_volume_applied = 0;
    if(ui->strip_ok)
    {
        ws2812_clear(&s_strip);
        (void)ws2812_show(&s_strip);
    }
    portENTER_CRITICAL(&s_fx_lock);
    memset(&s_fx, 0, sizeof(s_fx));
    s_fx.presence = LK_CAT_NONE;
    s_fx.hunt_cat = LK_CAT_NONE;
    portEXIT_CRITICAL(&s_fx_lock);
    fx_apply_prefs_(&ui->prefs);
    s_fx_stop = false;
    s_fx_done = false;
    s_fx_queue = xQueueCreate(LK_FX_DEPTH, sizeof(uint8_t));
    ui->fx_running = s_fx_queue != NULL &&
                     xTaskCreate(fx_task_, "lookout_fx", LK_FX_STACK, NULL, LK_FX_PRIO, NULL) == pdPASS;
    if(!ui->fx_running)
    {
        ESP_LOGW(TAG, "alert task unavailable; running without LED/buzzer alerts");
        s_fx_done = true;
    }
}

static void fx_stop_(lk_ui_t *ui)
{
    if(ui->fx_running)
    {
        s_fx_stop = true;
        const uint32_t start = now_ms_();
        while(!s_fx_done && (uint32_t)(now_ms_() - start) < LK_FX_STOP_WAIT_MS) vTaskDelay(pdMS_TO_TICKS(10));
    }
    if(!s_fx_done)
    {
        /* Never free what a running task may still touch. */
        ESP_LOGE(TAG, "alert task did not stop; leaving LEDs to it");
        return;
    }
    ui->fx_running = false;
    if(s_fx_queue != NULL)
    {
        vQueueDelete(s_fx_queue);
        s_fx_queue = NULL;
    }
    buzzer_tone(0U, 0U);
    buzzer_set_volume(100U);
    if(ui->strip_ok)
    {
        ws2812_clear(&s_strip);
        (void)ws2812_show(&s_strip);
        ws2812_deinit(&s_strip);
        ui->strip_ok = false;
        s_fx_strip_ok = false;
    }
    poom_led_rainbow_init();
    if(ui->rainbow_was_running) (void)poom_led_rainbow_start();
    ui->rainbow_was_running = false;
}

/* ======================================================================== */
/* Drawing helpers                                                          */
/* ======================================================================== */

static void text_(int16_t x, int16_t y, const char *s)
{
    poom_arduboy_set_cursor(x, y);
    (void)poom_arduboy_print(s);
}

/* Print at most max_chars characters. */
static void text_clip_(int16_t x, int16_t y, const char *s, size_t max_chars)
{
    char buf[24];
    if(max_chars >= sizeof(buf)) max_chars = sizeof(buf) - 1U;
    (void)snprintf(buf, sizeof(buf), "%.*s", (int)max_chars, s != NULL ? s : "");
    text_(x, y, buf);
}

static void text_right_(int16_t right, int16_t y, const char *s)
{
    text_((int16_t)(right - (int16_t)(6U * strlen(s))), y, s);
}

static void text_center_size_(int16_t y, const char *s, uint8_t size)
{
    int16_t w = (int16_t)(6U * size * strlen(s));
    if(w > ARDUBOY_WIDTH) w = ARDUBOY_WIDTH;
    text_((int16_t)((ARDUBOY_WIDTH - w) / 2), y, s);
}

static void text_center_(int16_t y, const char *s)
{
    text_center_size_(y, s, 1U);
}

static void tiny_(int16_t x, int16_t y, const char *s)
{
    poom_arduboy_draw_tiny_text(x, y, s, WHITE);
}

static void tiny_right_(int16_t right, int16_t y, const char *s)
{
    tiny_((int16_t)(right - poom_arduboy_tiny_text_width(s)), y, s);
}

static void tiny_center_(int16_t y, const char *s)
{
    tiny_((int16_t)((ARDUBOY_WIDTH - poom_arduboy_tiny_text_width(s)) / 2), y, s);
}

/* The 3x5 font only has 0-9, A-Z and : - . / so text from elsewhere
 * (evidence, type titles, device names, error names) is rewritten to read
 * well in it: a spaced '+' or '&' becomes AND, ';' '!' '?' end a phrase
 * with one '.', brackets, commas and quotes are dropped, anything else is
 * a space, and runs of spaces collapse. */
static void tiny_fit_(const char *in, char *out, size_t cap)
{
    size_t n = 0;
    if(out == NULL || cap == 0U) return;
    const char *p = in != NULL ? in : "";
    for(; *p != '\0'; ++p)
    {
        char c = *p;
        if(c >= 'a' && c <= 'z') c = (char)(c - ('a' - 'A'));
        char one[2] = {c, '\0'};
        const char *put = " ";
        if((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ':' || c == '-' || c == '.' || c == '/')
            put = one;
        else if((c == '+' || c == '&') && p > in && p[-1] == ' ' && p[1] == ' ')
            put = "AND";
        else if(c == ';' || c == '!' || c == '?')
        {
            /* End the phrase once: no space before the stop, never "..". */
            while(n > 0U && out[n - 1U] == ' ') --n;
            put = n > 0U && out[n - 1U] != '.' ? "." : "";
        }
        else if(c == ',' || c == '(' || c == ')' || c == '\'' || c == '"')
            put = "";
        for(; *put != '\0'; ++put)
        {
            if(*put == ' ' && (n == 0U || out[n - 1U] == ' ')) continue;
            if(n + 1U >= cap) break;
            out[n++] = *put;
        }
    }
    while(n > 0U && out[n - 1U] == ' ') --n;
    out[n] = '\0';
}

static void header_(const char *title, const char *right)
{
    char clipped[19];
    (void)snprintf(clipped, sizeof(clipped), "%s", title);
    text_(2, 2, clipped);
    if(right != NULL && right[0] != '\0')
    {
        /* The status text only shows when it clears the title. */
        const int16_t w = poom_arduboy_tiny_text_width(right);
        if((int16_t)(2 + 6 * (int16_t)strlen(clipped) + 3) <= (int16_t)(125 - w)) tiny_right_(125, 3, right);
    }
    poom_arduboy_fill_rect(0, 0, ARDUBOY_WIDTH, HEADER_H, INVERT);
}

/* Footer of key caps: "A:LIST|>:HUNT|B:BACK". Labels use the tiny font.
 * Returns the right edge of the last label (host tests check it fits). */
static int16_t footer_(const char *spec)
{
    int16_t right = 0;
    int16_t x = 0;
    const int16_t y = FOOTER_Y;
    const char *p = spec;
    while(p != NULL && *p != '\0' && x < ARDUBOY_WIDTH - 8)
    {
        const char key = *p++;
        if(*p == ':') ++p;
        char label[12];
        size_t n = 0;
        while(*p != '\0' && *p != '|' && n + 1U < sizeof(label)) label[n++] = *p++;
        label[n] = '\0';
        while(*p != '\0' && *p != '|') ++p;
        if(*p == '|') ++p;

        poom_arduboy_fill_rect(x, y, 7, 7, WHITE);
        switch(key)
        {
            case '<':
                poom_arduboy_fill_triangle((int16_t)(x + 4), (int16_t)(y + 1), (int16_t)(x + 4), (int16_t)(y + 5),
                                           (int16_t)(x + 2), (int16_t)(y + 3), BLACK);
                break;
            case '>':
                poom_arduboy_fill_triangle((int16_t)(x + 2), (int16_t)(y + 1), (int16_t)(x + 2), (int16_t)(y + 5),
                                           (int16_t)(x + 4), (int16_t)(y + 3), BLACK);
                break;
            default:
            {
                const char s[2] = {key, '\0'};
                poom_arduboy_draw_tiny_text((int16_t)(x + 2), (int16_t)(y + 1), s, BLACK);
                break;
            }
        }
        x = (int16_t)(x + 9);
        tiny_(x, (int16_t)(y + 1), label);
        right = (int16_t)(x + poom_arduboy_tiny_text_width(label));
        x = (int16_t)(right + 6);
    }
    return right;
}

static void select_bar_(int16_t y)
{
    poom_arduboy_fill_rect(0, (int16_t)(y - 1), LIST_W, ROW_STEP, INVERT);
}

static void scrollbar_(uint8_t first, uint8_t visible, uint8_t total)
{
    if(total <= visible) return;
    const int16_t top = 12;
    const int16_t h = (int16_t)(visible * ROW_STEP);
    int16_t thumb = (int16_t)((h * visible) / total);
    if(thumb < 4) thumb = 4;
    const int16_t y = (int16_t)(top + ((h - thumb) * first) / (total - visible));
    poom_arduboy_draw_fast_vline(126, top, h, WHITE);
    poom_arduboy_fill_rect(125, y, 3, thumb, WHITE);
}

static void live_dot_(int16_t x, int16_t y, bool live)
{
    poom_arduboy_draw_circle(x, y, 2, WHITE);
    if(live) poom_arduboy_fill_rect((int16_t)(x - 1), (int16_t)(y - 1), 3, 3, WHITE);
}

static void icon_(int16_t x, int16_t y, uint8_t cat)
{
    if(cat < LK_CAT_COUNT) poom_arduboy_draw_bitmap_rows(x, y, s_icons[cat], 8, 8, false);
}

static void list_window_(uint8_t sel, uint8_t *scroll, uint8_t total, uint8_t visible)
{
    if(total <= visible)
    {
        *scroll = 0;
        return;
    }
    if(sel < *scroll) *scroll = sel;
    if(sel >= (uint8_t)(*scroll + visible)) *scroll = (uint8_t)(sel - visible + 1U);
    if((uint8_t)(*scroll + visible) > total) *scroll = (uint8_t)(total - visible);
}

static void mac_short_(const uint8_t a[6], char *out, size_t n)
{
    (void)snprintf(out, n, "%02X%02X%02X:%02X%02X%02X", a[0], a[1], a[2], a[3], a[4], a[5]);
}

static void mac_full_(const uint8_t a[6], char *out, size_t n)
{
    (void)snprintf(out, n, "%02X:%02X:%02X:%02X:%02X:%02X", a[0], a[1], a[2], a[3], a[4], a[5]);
}

/* Header status: a radio that keeps failing to start, or an SD log that
 * stopped, replaces the phase for as long as it lasts. */
static void phase_text_(const lk_stats_t *st, char *out, size_t n)
{
    if(st->ble_error != ESP_OK || st->wifi_error != ESP_OK || st->log_failed)
    {
        (void)snprintf(out, n, "%s",
                       st->ble_error != ESP_OK && st->wifi_error != ESP_OK ? "RADIO ERR"
                       : st->ble_error != ESP_OK                           ? "BLE ERR"
                       : st->wifi_error != ESP_OK                          ? "WIFI ERR"
                                                                           : "LOG ERR");
        return;
    }
    const uint32_t secs = st->elapsed_ms / 1000U;
    char t[8];
    if(secs >= 6000U) (void)snprintf(t, sizeof(t), "99:59");
    else (void)snprintf(t, sizeof(t), "%lu:%02lu", (unsigned long)(secs / 60U), (unsigned long)(secs % 60U));
    switch(st->phase)
    {
        case LK_PHASE_BLE: (void)snprintf(out, n, "BLE %s", t); break;
        case LK_PHASE_WIFI: (void)snprintf(out, n, "W%u %s", (unsigned)st->channel, t); break;
        case LK_PHASE_STARTING: (void)snprintf(out, n, "START"); break;
        default: (void)snprintf(out, n, "... %s", t); break;
    }
}

static void toast_(lk_ui_t *ui, const char *line1, const char *line2)
{
    (void)snprintf(ui->toast1, sizeof(ui->toast1), "%s", line1 != NULL ? line1 : "");
    (void)snprintf(ui->toast2, sizeof(ui->toast2), "%s", line2 != NULL ? line2 : "");
    ui->toast_on = ui->toast1[0] != '\0';
    ui->toast_ms = now_ms_();
    ui->redraw = true;
}

static bool toast_live_(const lk_ui_t *ui, uint32_t now)
{
    return ui->toast_on && (uint32_t)(now - ui->toast_ms) < LK_TOAST_MS;
}

/* Toasts sit just above the footer and start on a row boundary, so the rows
 * above them stay whole: two lines cover the last two list rows, one line
 * the band above the footer. */
static void toast_draw_(const lk_ui_t *ui, uint32_t now)
{
    if(!toast_live_(ui, now)) return;
    const bool two = ui->toast2[0] != '\0';
    const int16_t y = two ? (int16_t)(ROW_Y0 + 3 * ROW_STEP - 1) : (int16_t)(FOOTER_Y - 11);
    const int16_t h = (int16_t)(FOOTER_Y - y);
    poom_arduboy_fill_rect(0, y, ARDUBOY_WIDTH, h, BLACK);
    poom_arduboy_draw_rect(1, y, ARDUBOY_WIDTH - 2, h, WHITE);
    text_center_((int16_t)(y + 2), ui->toast1);
    if(two) tiny_center_((int16_t)(y + 11), ui->toast2);
}

static void busy_screen_(const char *title, const char *line)
{
    poom_arduboy_clear();
    poom_arduboy_set_text_size(1);
    header_(title, NULL);
    text_center_(28, line);
    poom_arduboy_display();
}

/* ======================================================================== */
/* Engine glue                                                              */
/* ======================================================================== */

static const char *mode_title_(const lk_ui_t *ui)
{
    return ui->mode < LK_MODE_COUNT ? s_modes[ui->mode].title : "LOOKOUT";
}

static uint32_t cooldown_ms_(uint8_t cat)
{
    const uint8_t prio = lk_category_priority(cat);
    if(prio >= 85U) return 5000U;
    if(prio >= 50U) return 8000U;
    return 20000U;   /* trackers / beacons arrive in crowds */
}

static bool is_presence_cat_(uint8_t cat)
{
    return cat == LK_CAT_FLOCK || cat == LK_CAT_ALPR || cat == LK_CAT_RAVEN || cat == LK_CAT_AXON ||
           cat == LK_CAT_WATCH;
}

/* Rows: every type with at least one device, highest priority first. */
static void rows_rebuild_(lk_ui_t *ui)
{
    const uint8_t prev = ui->row_count > 0U && ui->live_sel < ui->row_count ? ui->rows[ui->live_sel] : LK_CAT_NONE;
    ui->row_count = 0;
    for(uint8_t c = 0; c < LK_CAT_COUNT; ++c)
    {
        if(ui->counts[c] == 0U) continue;
        uint8_t pos = ui->row_count;
        while(pos > 0U && lk_category_priority(ui->rows[pos - 1U]) < lk_category_priority(c))
        {
            ui->rows[pos] = ui->rows[pos - 1U];
            --pos;
        }
        ui->rows[pos] = c;
        ui->row_count++;
    }
    ui->live_sel = 0;
    for(uint8_t i = 0; i < ui->row_count; ++i)
    {
        if(ui->rows[i] == prev) ui->live_sel = i;
    }

    uint8_t live[LK_LED_COUNT];
    uint8_t live_count = 0;
    uint8_t presence = LK_CAT_NONE;
    for(uint8_t i = 0; i < ui->row_count; ++i)
    {
        const uint8_t c = ui->rows[i];
        if((ui->live_mask & LK_CAT_BIT(c)) == 0U) continue;
        if(live_count < LK_LED_COUNT) live[live_count++] = c;
        if(presence == LK_CAT_NONE && is_presence_cat_(c)) presence = c;
    }
    fx_set_live_(live, live_count, presence);
}

static void list_refresh_(lk_ui_t *ui)
{
    const int n = lk_engine_devices(ui->cat, ui->list, LK_LIST_CAP);
    if(n < 0) return;   /* table busy: keep the last snapshot */
    ui->list_count = n;
    if(n == 0)
    {
        ui->cat_sel = 0;
        ui->sel_valid = false;
        return;
    }
    if(ui->sel_valid)
    {
        for(int i = 0; i < n; ++i)
        {
            if(ui->list[i].transport == ui->sel_transport && memcmp(ui->list[i].addr, ui->sel_addr, 6) == 0)
            {
                ui->cat_sel = (uint8_t)i;
                return;
            }
        }
    }
    if(ui->cat_sel >= (uint8_t)n) ui->cat_sel = (uint8_t)(n - 1);
    ui->sel_transport = ui->list[ui->cat_sel].transport;
    memcpy(ui->sel_addr, ui->list[ui->cat_sel].addr, 6);
    ui->sel_valid = true;
}

static void toast_detection_(lk_ui_t *ui, const lk_event_t *ev)
{
    char l1[22];
    char who[18];
    char l2[33];
    (void)snprintf(l1, sizeof(l1), "NEW %s", lk_category_label(ev->category));
    who[0] = '\0';
    if(ev->name[0] != '\0') tiny_fit_(ev->name, who, sizeof(who));
    if(who[0] == '\0') mac_short_(ev->addr, who, sizeof(who));
    (void)snprintf(l2, sizeof(l2), "%s  %dDBM", who, ev->rssi);
    toast_(ui, l1, l2);
}

/* Each new device type gets its own signature once per cooldown; several new
 * types are played one after another (highest priority first) so every type
 * is announced with its own colors and sound, never on top of each other. */
static void alert_fire_(lk_ui_t *ui, uint32_t now)
{
    if(ui->pending_mask == 0U) return;
    if(ui->any_alert && (uint32_t)(now - ui->last_alert_ms) < LK_ALERT_GAP_MS) return;
    uint8_t best = LK_CAT_NONE;
    for(uint8_t c = 0; c < LK_CAT_COUNT; ++c)
    {
        if((ui->pending_mask & LK_CAT_BIT(c)) == 0U) continue;
        if(best == LK_CAT_NONE || lk_category_priority(c) > lk_category_priority(best)) best = c;
    }
    if(best == LK_CAT_NONE) return;
    ui->pending_mask &= ~LK_CAT_BIT(best);
    toast_detection_(ui, &ui->last_ev[best]);
    fx_send_(ui, best);
    ui->alerted_mask |= LK_CAT_BIT(best);
    ui->cat_alert_ms[best] = now;
    ui->last_alert_ms = now;
    ui->any_alert = true;
}

static void events_(lk_ui_t *ui, uint32_t now)
{
    lk_event_t ev;
    bool any = false;
    for(int i = 0; i < 16 && lk_engine_pop_event(&ev); ++i)
    {
        if(ev.category >= LK_CAT_COUNT) continue;
        any = true;
        ui->flash_ms[ev.category] = now;
        ui->flash_mask |= LK_CAT_BIT(ev.category);
        ui->last_ev[ev.category] = ev;
        const bool eligible = (ui->alerted_mask & LK_CAT_BIT(ev.category)) == 0U ||
                              (uint32_t)(now - ui->cat_alert_ms[ev.category]) >= cooldown_ms_(ev.category);
        if(eligible) ui->pending_mask |= LK_CAT_BIT(ev.category);
    }
    if(any)
    {
        ui->poll.force = true;   /* show the new count right away */
        ui->redraw = true;
    }
    if(ui->screen == SCR_HUNT)
    {
        ui->pending_mask = 0U;   /* the hunt owns the LEDs and buzzer */
        return;
    }
    alert_fire_(ui, now);
}

/* Category hunt: show the current member by name when the table has one
 * (names can arrive later in a scan response, so unnamed members are looked
 * up again every second). */
static void hunt_member_label_(lk_hunt_ui_t *h, uint32_t now, bool changed)
{
    if(!changed && (h->label_named || (uint32_t)(now - h->label_ms) < 1000U)) return;
    h->label_ms = now;
    lk_device_t d;
    if(lk_engine_device(h->transport, h->addr, &d) > 0 && d.name[0] != '\0')
    {
        (void)snprintf(h->label, sizeof(h->label), "%.21s", d.name);
        h->label_named = true;
    }
    else if(changed || !h->label_named)
    {
        mac_short_(h->addr, h->label, sizeof(h->label));
        h->label_named = false;
    }
}

static void hunt_poll_(lk_ui_t *ui, uint32_t now)
{
    lk_hunt_ui_t *h = &ui->hunt;
    lk_hunt_status_t hs;
    lk_engine_hunt_status(&hs);
    if(!hs.active) return;
    h->channel = hs.channel;
    h->age_ms = hs.age_ms;
    if(hs.have_sample && hs.samples != h->samples)
    {
        if(h->by_category && memcmp(hs.addr, h->addr, 6) != 0)
        {
            memcpy(h->addr, hs.addr, 6);   /* another member took over */
            /* Its readings are not comparable with the last member's. */
            h->have_ema = false;
            h->have_peak = false;
            h->trend = 0;
            hunt_member_label_(h, now, true);
        }
        h->samples = hs.samples;
        const int16_t s = (int16_t)(hs.rssi * 10);
        h->ema_x10 = h->have_ema ? (int16_t)((h->ema_x10 * 65 + s * 35) / 100) : s;
        if(!h->have_ema)
        {
            h->trend_ref = h->ema_x10;
            h->trend_ms = now;
        }
        h->have_ema = true;
        const int8_t whole = (int8_t)(h->ema_x10 / 10);
        if(!h->have_peak || whole > h->peak)
        {
            h->peak = whole;
            h->have_peak = true;
        }
        ui->redraw = true;
    }
    if(h->by_category && h->label[0] != '\0') hunt_member_label_(h, now, false);
    const uint32_t lost_after = h->transport == LK_TR_BLE ? 6000U : 9000U;
    const bool lost = !hs.have_sample || hs.age_ms > lost_after;
    if(lost && !h->lost)
    {
        h->lost = true;
        if(h->seen) fx_send_(ui, FX_LOST);
        ui->redraw = true;
    }
    else if(!lost && h->lost)
    {
        h->lost = false;
        h->seen = true;
        fx_send_(ui, FX_FOUND);
        ui->redraw = true;
    }
    if(h->have_ema && (uint32_t)(now - h->trend_ms) >= 1000U)
    {
        const int16_t d = (int16_t)(h->ema_x10 - h->trend_ref);
        h->trend = d >= 20 ? 1 : d <= -20 ? -1 : 0;
        h->trend_ref = h->ema_x10;
        h->trend_ms = now;
    }
    /* BLE and Wi-Fi need different scales: a Wi-Fi radio is much louder. */
    const int16_t floor_x10 = h->transport == LK_TR_BLE ? -900 : -850;
    const int16_t ceil_x10 = h->transport == LK_TR_BLE ? -450 : -400;
    int32_t prox = h->have_ema ? ((int32_t)(h->ema_x10 - floor_x10) * 1000) / (ceil_x10 - floor_x10) : 0;
    if(prox < 0) prox = 0;
    if(prox > 1000) prox = 1000;
    h->prox = (uint16_t)prox;
    fx_set_hunt_(true, h->category, h->lost, h->prox);
}

static void poll_(lk_ui_t *ui, uint32_t now)
{
    if(!ui->scanning) return;
    events_(ui, now);
    /* A row stops flashing for good once its time is up. */
    for(uint8_t c = 0; c < LK_CAT_COUNT; ++c)
    {
        if((ui->flash_mask & LK_CAT_BIT(c)) != 0U && (uint32_t)(now - ui->flash_ms[c]) >= LK_FLASH_MS)
            ui->flash_mask &= ~LK_CAT_BIT(c);
    }
    if(every_due_(&ui->poll, now, LK_POLL_MS))
    {
        uint16_t counts[LK_CAT_COUNT];
        uint32_t live = 0;
        uint32_t total = 0;
        if(lk_engine_counts(counts, &live, &total))
        {
            if(memcmp(counts, ui->counts, sizeof(counts)) != 0 || live != ui->live_mask) ui->redraw = true;
            memcpy(ui->counts, counts, sizeof(counts));
            ui->live_mask = live;
            ui->total = total;
            rows_rebuild_(ui);
        }
        const lk_stats_t before = ui->stats;
        lk_engine_stats(&ui->stats);
        if(ui->stats.ble_error != before.ble_error || ui->stats.wifi_error != before.wifi_error ||
           ui->stats.log_failed != before.log_failed)
            ui->redraw = true;
        if(ui->stats.log_failed && !ui->log_warned)
        {
            ui->log_warned = true;
            toast_(ui, "SD LOG STOPPED", "CHECK THE SD CARD");
        }
    }
    if(ui->screen == SCR_CATEGORY && every_due_(&ui->list_poll, now, LK_LIST_POLL_MS))
    {
        list_refresh_(ui);
        ui->redraw = true;
    }
    if(ui->screen == SCR_DETAIL && every_due_(&ui->detail_poll, now, LK_DETAIL_POLL_MS))
    {
        lk_device_t d;
        const int found = lk_engine_device(ui->detail.transport, ui->detail.addr, &d);
        if(found > 0)
        {
            ui->detail = d;
            ui->detail_found = true;
        }
        else if(found == 0)
        {
            ui->detail_found = false;   /* evicted: keep the last snapshot, say GONE */
        }
        ui->redraw = true;
    }
    if(ui->screen == SCR_HUNT) hunt_poll_(ui, now);
}

/* Other BLE users are stopped through their own APIs (as FIND MY BEEP does)
 * so their state flags stay honest before LOOKOUT takes the scanner. */
static void ble_owners_stop_(void)
{
    poom_ble_spam_app_stop();
    poom_ble_tracker_stop();
    (void)poom_ble_detector_stop();
    (void)poom_ble_scan_stop();
    (void)poom_ble_gatt_client_stop();
    poom_ble_gatt_client_set_remote_bda(NULL);
    poom_ble_gatt_client_set_remote_device_name(NULL);
    poom_ble_gatt_client_set_recon_mode(false);
    poom_ble_gatt_client_set_bonding(false);
}

static void scan_start_(lk_ui_t *ui, uint8_t mode)
{
    const lk_mode_t *m = &s_modes[mode];
    lk_config_t cfg = {
        .category_mask = m->mask != 0U ? m->mask : ui->prefs.mask,
        .min_confidence = m->min_conf != LK_INHERIT ? m->min_conf : ui->prefs.min_conf,
        .radios = m->radios != LK_INHERIT ? m->radios : ui->prefs.radios,
        .wifi_5ghz = ui->prefs.wifi_5ghz != 0U,
        .ble_active = ui->prefs.ble_active != 0U,
        .sd_log = ui->prefs.sd_log != 0U,
    };
    if(cfg.category_mask == 0U)
    {
        toast_(ui, "NO TARGETS", "PICK AT LEAST ONE TYPE");
        ui->screen = SCR_TARGETS;
        ui->tgt_sel = 0;
        ui->tgt_scroll = 0;
        return;
    }
    busy_screen_(m->title, "STARTING...");
    /* An earlier stop that timed out leaves its engine to be finished here. */
    if(lk_engine_running() && lk_engine_stop() != ESP_OK)
    {
        toast_(ui, "RADIO BUSY", "TRY AGAIN IN A MOMENT");
        return;
    }
    ble_owners_stop_();
    const esp_err_t err = lk_engine_start(&cfg);
    if(err != ESP_OK)
    {
        ESP_LOGE(TAG, "engine start failed: %s", esp_err_to_name(err));
        char why[24];
        tiny_fit_(esp_err_to_name(err), why, sizeof(why));
        toast_(ui, "START FAILED", why);
        return;
    }
    ui->mode = mode;
    ui->scanning = true;
    ui->types_scanned = mask_count_(cfg.category_mask);
    memset(ui->counts, 0, sizeof(ui->counts));
    ui->flash_mask = 0U;
    memset(ui->cat_alert_ms, 0, sizeof(ui->cat_alert_ms));
    memset(&ui->stats, 0, sizeof(ui->stats));
    ui->live_mask = 0;
    ui->total = 0;
    ui->row_count = 0;
    ui->live_sel = 0;
    ui->live_scroll = 0;
    ui->alerted_mask = 0;
    ui->pending_mask = 0;
    ui->any_alert = false;
    ui->log_warned = false;
    ui->poll.force = true;
    ui->screen = SCR_LIVE;
    fx_set_scan_(true);
}

/* Returns false when the radio engine did not stop in time. THREAT DETECT
 * then stays in the scan, because the engine's task still owns the radios,
 * and the next B (or the next start) finishes the stop. */
static bool scan_stop_(lk_ui_t *ui)
{
    if(!ui->scanning) return true;
    busy_screen_(mode_title_(ui), "STOPPING...");
    lk_engine_hunt_stop();
    if(ui->hunt.active)
    {
        ui->hunt.active = false;
        fx_set_hunt_(false, LK_CAT_NONE, false, 0);
        if(ui->screen == SCR_HUNT) ui->screen = SCR_LIVE;
    }
    if(lk_engine_stop() != ESP_OK)
    {
        ESP_LOGE(TAG, "radio engine did not stop in time");
        toast_(ui, "RADIO BUSY", "PRESS B TO TRY AGAIN");
        return false;
    }
    ui->scanning = false;
    fx_set_scan_(false);
    ui->screen = SCR_HUB;
    return true;
}

static void hunt_begin_(lk_ui_t *ui, bool by_category, const lk_device_t *dev, uint8_t category)
{
    lk_hunt_ui_t *h = &ui->hunt;
    const esp_err_t err = by_category ? lk_engine_hunt_category(category)
                                      : lk_engine_hunt_device(dev->transport, dev->addr, dev->channel);
    if(err != ESP_OK)
    {
        char why[24];
        tiny_fit_(esp_err_to_name(err), why, sizeof(why));
        toast_(ui, "HUNT FAILED", why);
        return;
    }
    memset(h, 0, sizeof(*h));
    h->active = true;
    h->by_category = by_category;
    h->lost = true;
    h->back = ui->screen;
    if(by_category)
    {
        lk_hunt_status_t hs;
        lk_engine_hunt_status(&hs);
        h->transport = hs.transport;
        h->category = category;
        h->label[0] = '\0';   /* filled in when the first member is heard */
    }
    else
    {
        h->transport = dev->transport;
        h->category = dev->category;
        memcpy(h->addr, dev->addr, 6);
        if(dev->name[0] != '\0') (void)snprintf(h->label, sizeof(h->label), "%.21s", dev->name);
        else mac_full_(dev->addr, h->label, sizeof(h->label));
    }
    ui->pending_mask = 0U;
    ui->screen = SCR_HUNT;
    fx_set_hunt_(true, h->category, true, 0);
}

static void hunt_end_(lk_ui_t *ui)
{
    lk_engine_hunt_stop();
    ui->hunt.active = false;
    fx_set_hunt_(false, LK_CAT_NONE, false, 0);
    ui->screen = ui->hunt.back;
    ui->list_poll.force = true;
    ui->detail_poll.force = true;
}

static void sound_toggle_(lk_ui_t *ui)
{
    ui->prefs.sound = ui->prefs.sound != 0U ? 0U : 1U;
    ui->prefs_dirty = true;
    fx_apply_prefs_(&ui->prefs);
    toast_(ui, ui->prefs.sound != 0U ? "SOUND ON" : "SOUND OFF", NULL);
}

/* ======================================================================== */
/* Screens                                                                  */
/* ======================================================================== */

static void hub_hint_(const lk_ui_t *ui, uint8_t item, char *out, size_t n)
{
    if(item == 0U)
    {
        (void)snprintf(out, n, "%u OF %u TYPES  MIN %s", (unsigned)mask_count_(ui->prefs.mask),
                       (unsigned)LK_CAT_COUNT, lk_confidence_name(ui->prefs.min_conf));
    }
    else if(item < LK_MODE_COUNT) (void)snprintf(out, n, "%s", s_modes[item].hint);
    else if(item == HUB_TARGETS) (void)snprintf(out, n, "CHOOSE WHAT LOOKOUT SCANS FOR");
    else (void)snprintf(out, n, "RADIOS/ALERTS/SD LOG");
}

static void draw_hub_(lk_ui_t *ui)
{
    char hint[40];
    header_("THREAT DETECT", NULL);
    list_window_(ui->hub_sel, &ui->hub_scroll, HUB_COUNT, HINT_ROWS);
    for(uint8_t r = 0; r < HINT_ROWS; ++r)
    {
        const uint8_t i = (uint8_t)(ui->hub_scroll + r);
        if(i >= HUB_COUNT) break;
        const int16_t y = (int16_t)(ROW_Y0 + r * ROW_STEP);
        const char *label = i < LK_MODE_COUNT ? s_modes[i].title : i == HUB_TARGETS ? "TARGETS" : "SETTINGS";
        text_(4, y, label);
        if(i >= LK_MODE_COUNT) text_(112, y, ">");
        if(i == ui->hub_sel) select_bar_(y);
    }
    poom_arduboy_draw_fast_hline(0, (int16_t)(HINT_Y - 2), LIST_W, WHITE);
    hub_hint_(ui, ui->hub_sel, hint, sizeof(hint));
    tiny_(2, HINT_Y, hint);
    scrollbar_(ui->hub_scroll, HINT_ROWS, HUB_COUNT);
    (void)footer_(ui->hub_sel < LK_MODE_COUNT ? "A:START|B:EXIT" : "A:OPEN|B:EXIT");
}

static void draw_radar_(const lk_ui_t *ui)
{
    const int16_t cx = 64;
    const int16_t cy = 30;
    char line[40];
    poom_arduboy_draw_circle(cx, cy, 14, WHITE);
    poom_arduboy_draw_circle(cx, cy, 7, WHITE);
    poom_arduboy_draw_pixel(cx, cy, WHITE);
    const uint8_t k = (uint8_t)(ui->anim % 16U);
    const uint8_t k2 = (uint8_t)((ui->anim + 15U) % 16U);
    poom_arduboy_draw_line(cx, cy, (int16_t)(cx + s_cos16[k]), (int16_t)(cy + s_cos16[(k + 12U) % 16U]), WHITE);
    poom_arduboy_draw_pixel((int16_t)(cx + s_cos16[k2] / 2), (int16_t)(cy + s_cos16[(k2 + 12U) % 16U] / 2), WHITE);

    (void)snprintf(line, sizeof(line), "%lu", (unsigned long)ui->stats.ble_adverts);
    tiny_(2, 20, "BLE");
    tiny_(2, 27, line);
    (void)snprintf(line, sizeof(line), "%lu", (unsigned long)ui->stats.wifi_frames);
    tiny_right_(123, 20, "WIFI");
    tiny_right_(123, 27, line);
    if(ui->stats.rules_loaded > 0U)
    {
        (void)snprintf(line, sizeof(line), "SD %u", (unsigned)ui->stats.rules_loaded);
        tiny_(2, 36, line);
    }
    if(ui->stats.rules_bad_line > 0)
    {
        /* First targets.csv line that was skipped. */
        (void)snprintf(line, sizeof(line), "BAD L%d", ui->stats.rules_bad_line > 9999 ? 9999 : ui->stats.rules_bad_line);
        tiny_right_(123, 36, line);
    }
    if(ui->stats.ble_error != ESP_OK) tiny_(2, 42, "BLE ERR");
    if(ui->stats.wifi_error != ESP_OK) tiny_right_(123, 42, "WIFI ERR");
    (void)snprintf(line, sizeof(line), "LISTENING FOR %u TYPES", (unsigned)ui->types_scanned);
    tiny_center_(48, line);
}

static void draw_live_(lk_ui_t *ui, uint32_t now)
{
    char right[16];
    char num[8];
    phase_text_(&ui->stats, right, sizeof(right));
    header_(mode_title_(ui), right);
    if(ui->row_count == 0U)
    {
        draw_radar_(ui);
        (void)footer_(ui->prefs.sound != 0U ? "<:MUTE|B:STOP" : "<:UNMUTE|B:STOP");
        return;
    }
    if(ui->live_sel >= ui->row_count) ui->live_sel = (uint8_t)(ui->row_count - 1U);
    list_window_(ui->live_sel, &ui->live_scroll, ui->row_count, ROWS);
    for(uint8_t r = 0; r < ROWS; ++r)
    {
        const uint8_t i = (uint8_t)(ui->live_scroll + r);
        if(i >= ui->row_count) break;
        const uint8_t c = ui->rows[i];
        const int16_t y = (int16_t)(ROW_Y0 + r * ROW_STEP);
        icon_(2, (int16_t)(y - 1), c);
        text_(12, y, lk_category_label(c));
        (void)snprintf(num, sizeof(num), "%u", (unsigned)ui->counts[c]);
        text_right_(114, y, num);
        live_dot_(120, (int16_t)(y + 3), (ui->live_mask & LK_CAT_BIT(c)) != 0U);
        const bool flashing = (ui->flash_mask & LK_CAT_BIT(c)) != 0U && (uint32_t)(now - ui->flash_ms[c]) < LK_FLASH_MS &&
                              ((now / 200U) % 2U) == 0U;
        if((i == ui->live_sel) != flashing) select_bar_(y);
    }
    scrollbar_(ui->live_scroll, ROWS, ui->row_count);
    (void)footer_(ui->prefs.sound != 0U ? "A:LIST|>:HUNT|<:MUTE|B:STOP" : "A:LIST|>:HUNT|<:UNMUTE|B:STOP");
}

static void draw_category_(lk_ui_t *ui)
{
    char title[20];
    char right[16];
    char line[24];
    (void)snprintf(title, sizeof(title), "%s %u", lk_category_label(ui->cat), (unsigned)ui->counts[ui->cat]);
    phase_text_(&ui->stats, right, sizeof(right));
    header_(title, right);
    if(ui->list_count <= 0)
    {
        text_center_(28, "NOTHING HERE YET");
        (void)footer_("B:BACK");
        return;
    }
    const uint8_t total = (uint8_t)ui->list_count;
    if(ui->cat_sel >= total) ui->cat_sel = (uint8_t)(total - 1U);
    list_window_(ui->cat_sel, &ui->cat_scroll, total, ROWS);
    const uint32_t now = now_ms_();
    for(uint8_t r = 0; r < ROWS; ++r)
    {
        const uint8_t i = (uint8_t)(ui->cat_scroll + r);
        if(i >= total) break;
        const lk_device_t *d = &ui->list[i];
        const int16_t y = (int16_t)(ROW_Y0 + r * ROW_STEP);
        if(d->name[0] != '\0') text_clip_(2, y, d->name, 13U);
        else
        {
            mac_short_(d->addr, line, sizeof(line));
            text_(2, y, line);
        }
        (void)snprintf(line, sizeof(line), "%d", d->rssi);
        text_right_(106, y, line);
        tiny_(109, (int16_t)(y + 1), d->transport == LK_TR_BLE ? "B" : "W");
        live_dot_(119, (int16_t)(y + 3), (uint32_t)(now - d->last_ms) <= LK_LIVE_MS);
        if(i == ui->cat_sel) select_bar_(y);
    }
    scrollbar_(ui->cat_scroll, ROWS, total);
    (void)footer_("A:INFO|>:HUNT|B:BACK");
}

/* Word-wrap into the tiny font (31 columns from x=2). Draws at most
 * max_lines lines and returns how many the whole text needs. */
static uint8_t tiny_wrap_(int16_t y, const char *s, uint8_t max_lines)
{
    char line[32];
    const size_t cols = sizeof(line) - 1U;
    uint8_t lines = 0;
    while(s != NULL)
    {
        while(*s == ' ') ++s;
        if(*s == '\0') break;
        const size_t len = strlen(s);
        size_t take = len;
        if(len > cols)
        {
            take = cols;
            while(take > 0U && s[take] != ' ') --take;
            if(take == 0U) take = cols;
        }
        if(lines < max_lines)
        {
            memcpy(line, s, take);
            line[take] = '\0';
            tiny_(2, (int16_t)(y + lines * 6), line);
        }
        if(lines < UINT8_MAX) ++lines;
        s += take;
    }
    return lines;
}

/* "45S", "12M", "3H" */
static void age_text_(uint32_t ms, char *out, size_t n)
{
    const uint32_t secs = ms / 1000U;
    if(secs < 60U) (void)snprintf(out, n, "%luS", (unsigned long)secs);
    else if(secs < 3600U) (void)snprintf(out, n, "%luM", (unsigned long)(secs / 60U));
    else (void)snprintf(out, n, "%luH", (unsigned long)(secs / 3600U));
}

static void draw_detail_(lk_ui_t *ui)
{
    const lk_device_t *d = &ui->detail;
    const uint32_t now = now_ms_();
    char line[40];
    char ago[8];
    char fit[72];
    header_(lk_category_label(d->category), ui->detail_found ? lk_confidence_name(d->confidence) : "GONE");
    text_clip_(2, 13, d->name[0] != '\0' ? d->name : "(NO NAME)", 21U);
    mac_full_(d->addr, line, sizeof(line));
    text_(2, 22, line);
    if(d->transport == LK_TR_WIFI)
        (void)snprintf(line, sizeof(line), "WIFI CH%u  %dDBM  BEST %d", (unsigned)d->channel, d->rssi, d->best_rssi);
    else
        (void)snprintf(line, sizeof(line), "BLE  %dDBM  BEST %d  %s", d->rssi, d->best_rssi,
                       (d->addr_type == 0U || d->addr_type == 2U) ? "PUBLIC" : "RANDOM");
    tiny_(2, 31, line);
    age_text_((uint32_t)(now - d->last_ms), ago, sizeof(ago));
    (void)snprintf(line, sizeof(line), "SEEN %s AGO  HITS %u", ago, (unsigned)d->hits);
    tiny_(2, 38, line);
    tiny_fit_(d->evidence, fit, sizeof(fit));
    (void)tiny_wrap_(45, fit, 2U);
    (void)footer_("A:HUNT|B:BACK");
}

static void draw_hunt_(lk_ui_t *ui)
{
    static const char *const levels[5] = {"FREEZING", "COLD", "WARM", "HOT", "BOILING"};
    lk_hunt_ui_t *h = &ui->hunt;
    char line[40];
    char right[12];
    const bool radio_err = (h->transport == LK_TR_BLE ? ui->stats.ble_error : ui->stats.wifi_error) != ESP_OK;
    (void)snprintf(line, sizeof(line), "HUNT %s", lk_category_label(h->category));
    if(radio_err) (void)snprintf(right, sizeof(right), "%s", h->transport == LK_TR_BLE ? "BLE ERR" : "WIFI ERR");
    else if(h->transport == LK_TR_WIFI && h->channel != 0U) (void)snprintf(right, sizeof(right), "WIFI %u", (unsigned)h->channel);
    else (void)snprintf(right, sizeof(right), "%s", h->transport == LK_TR_WIFI ? "WIFI" : "BLE");
    header_(line, right);
    if(!h->by_category) text_clip_(2, 13, h->label, 21U);
    else if(h->label[0] == '\0') text_(2, 13, "STRONGEST IN RANGE");
    else
    {
        tiny_(2, 15, "STRONGEST");
        text_clip_(40, 13, h->label, 14U);
    }
    if(h->lost || !h->have_ema)
    {
        poom_arduboy_set_text_size(2);
        text_center_size_(29, h->seen ? "LOST" : "SEARCHING", 2U);
        poom_arduboy_set_text_size(1);
        tiny_center_(47, radio_err ? "RADIO FAILED  RETRYING" : h->seen ? "SIGNAL LOST  KEEP MOVING"
                                                                        : "WAITING FOR THE TARGET");
    }
    else
    {
        const int whole = h->ema_x10 / 10;
        (void)snprintf(line, sizeof(line), "%d", whole);
        poom_arduboy_set_text_size(3);
        text_(2, 23, line);
        poom_arduboy_set_text_size(1);
        uint8_t level = (uint8_t)(h->prox / 200U);
        if(level > 4U) level = 4U;
        text_(78, 24, levels[level]);
        (void)snprintf(line, sizeof(line), "PEAK %d", h->peak);
        tiny_(78, 34, line);
        if(h->age_ms < 1000U) (void)snprintf(line, sizeof(line), "LIVE");
        else (void)snprintf(line, sizeof(line), "%luS AGO", (unsigned long)(h->age_ms / 1000U));
        tiny_(78, 40, line);
        if(h->trend > 0) poom_arduboy_fill_triangle(116, 39, 122, 39, 119, 34, WHITE);       /* closer */
        else if(h->trend < 0) poom_arduboy_fill_triangle(116, 34, 122, 34, 119, 39, WHITE);  /* farther */
        poom_arduboy_draw_rect(2, 47, 124, 8, WHITE);
        const int16_t w = (int16_t)((120U * h->prox) / 1000U);
        if(w > 0) poom_arduboy_fill_rect(4, 49, w, 4, WHITE);
    }
    (void)footer_(ui->prefs.sound != 0U ? "A:PEAK|<:MUTE|B:BACK" : "A:PEAK|<:UNMUTE|B:BACK");
}

static void draw_targets_(lk_ui_t *ui)
{
    char right[8];
    const uint8_t total = (uint8_t)(LK_CAT_COUNT + 2U);
    (void)snprintf(right, sizeof(right), "%u/%u", (unsigned)mask_count_(ui->prefs.mask), (unsigned)LK_CAT_COUNT);
    header_("TARGETS", right);
    list_window_(ui->tgt_sel, &ui->tgt_scroll, total, HINT_ROWS);
    for(uint8_t r = 0; r < HINT_ROWS; ++r)
    {
        const uint8_t i = (uint8_t)(ui->tgt_scroll + r);
        if(i >= total) break;
        const int16_t y = (int16_t)(ROW_Y0 + r * ROW_STEP);
        if(i == 0U) text_(4, y, "SELECT ALL");
        else if(i == 1U) text_(4, y, "CLEAR ALL");
        else
        {
            const uint8_t c = (uint8_t)(i - 2U);
            poom_arduboy_draw_rect(2, y, 7, 7, WHITE);
            if((ui->prefs.mask & LK_CAT_BIT(c)) != 0U) poom_arduboy_fill_rect(4, (int16_t)(y + 2), 3, 3, WHITE);
            icon_(12, (int16_t)(y - 1), c);
            text_(23, y, lk_category_label(c));
        }
        if(i == ui->tgt_sel) select_bar_(y);
    }
    poom_arduboy_draw_fast_hline(0, (int16_t)(HINT_Y - 2), LIST_W, WHITE);
    if(ui->tgt_sel >= 2U)
    {
        char fit[40];
        tiny_fit_(lk_category_title((uint8_t)(ui->tgt_sel - 2U)), fit, sizeof(fit));
        tiny_(2, HINT_Y, fit);
    }
    else tiny_(2, HINT_Y, "LOOKOUT COUNTS CHECKED TYPES");
    scrollbar_(ui->tgt_scroll, HINT_ROWS, total);
    (void)footer_("A:TOGGLE|B:SAVE");
}

static const char *setting_label_(uint8_t id)
{
    switch(id)
    {
        case SET_RADIOS: return "RADIOS";
        case SET_5GHZ: return "5 GHZ";
        case SET_BLESCAN: return "BLE SCAN";
        case SET_MINCONF: return "MIN MATCH";
        case SET_SOUND: return "SOUND";
        case SET_LEDS: return "LEDS";
        case SET_HEARTBEAT: return "HEARTBEAT";
        case SET_VOLUME: return "VOLUME";
        case SET_BRIGHT: return "LED BRIGHT";
        case SET_SDLOG: return "SD LOG";
        default: return "";
    }
}

static const char *setting_hint_(const lk_prefs_t *p, uint8_t id)
{
    switch(id)
    {
        case SET_RADIOS: return "BOTH TAKE TURNS EVERY 6 S";
        case SET_5GHZ: return "ALSO HOP COMMON 5 GHZ CHANNELS";
        case SET_BLESCAN: return p->ble_active != 0U ? "ACTIVE SENDS SCAN REQUESTS" : "PASSIVE NEVER TRANSMITS";
        case SET_MINCONF: return "LOWEST MATCH GRADE TO COUNT";
        case SET_SOUND: return "BUZZER ALERTS";
        case SET_LEDS: return "RGB ALERTS AND LIVE GLOW";
        case SET_HEARTBEAT: return "FOR FLOCK ALPR RAVEN AXON WATCH";
        case SET_VOLUME: return "BUZZER LEVEL";
        case SET_BRIGHT: return "RGB BRIGHTNESS";
        case SET_SDLOG: return "SAVE HITS TO SD /LOOKOUT";
        default: return "";
    }
}

static void setting_value_(const lk_prefs_t *p, uint8_t id, char *out, size_t n)
{
    static const char *const radios[LK_RADIOS_COUNT] = {"BLE+WIFI", "BLE", "WIFI"};
    static const char *const conf[4] = {"-", "WEAK", "MEDIUM", "STRONG"};
    switch(id)
    {
        case SET_RADIOS: (void)snprintf(out, n, "%s", radios[p->radios < LK_RADIOS_COUNT ? p->radios : 0U]); break;
        case SET_5GHZ: (void)snprintf(out, n, "%s", p->wifi_5ghz != 0U ? "ON" : "OFF"); break;
        case SET_BLESCAN: (void)snprintf(out, n, "%s", p->ble_active != 0U ? "ACTIVE" : "PASSIVE"); break;
        case SET_MINCONF: (void)snprintf(out, n, "%s", conf[p->min_conf <= LK_CONF_STRONG ? p->min_conf : 0U]); break;
        case SET_SOUND: (void)snprintf(out, n, "%s", p->sound != 0U ? "ON" : "OFF"); break;
        case SET_LEDS: (void)snprintf(out, n, "%s", p->leds != 0U ? "ON" : "OFF"); break;
        case SET_HEARTBEAT: (void)snprintf(out, n, "%s", p->heartbeat != 0U ? "ON" : "OFF"); break;
        case SET_VOLUME: (void)snprintf(out, n, "%u%%", (unsigned)p->volume); break;
        case SET_BRIGHT: (void)snprintf(out, n, "%u%%", (unsigned)p->bright); break;
        case SET_SDLOG: (void)snprintf(out, n, "%s", p->sd_log != 0U ? "ON" : "OFF"); break;
        default: out[0] = '\0'; break;
    }
}

static uint8_t step_pct_(uint8_t v, int dir)
{
    int next = (int)v + dir * 20;
    if(next > 100) next = 20;
    if(next < 20) next = 100;
    return (uint8_t)next;
}

static void setting_change_(lk_ui_t *ui, uint8_t id, int dir)
{
    lk_prefs_t *p = &ui->prefs;
    switch(id)
    {
        case SET_RADIOS:
            p->radios = (uint8_t)((p->radios + (dir > 0 ? 1U : LK_RADIOS_COUNT - 1U)) % LK_RADIOS_COUNT);
            break;
        case SET_5GHZ: p->wifi_5ghz ^= 1U; break;
        case SET_BLESCAN: p->ble_active ^= 1U; break;
        case SET_MINCONF:
            p->min_conf = (uint8_t)(dir > 0 ? (p->min_conf >= LK_CONF_STRONG ? LK_CONF_WEAK : p->min_conf + 1U)
                                            : (p->min_conf <= LK_CONF_WEAK ? LK_CONF_STRONG : p->min_conf - 1U));
            break;
        case SET_SOUND: p->sound ^= 1U; break;
        case SET_LEDS: p->leds ^= 1U; break;
        case SET_HEARTBEAT: p->heartbeat ^= 1U; break;
        case SET_VOLUME: p->volume = step_pct_(p->volume, dir); break;
        case SET_BRIGHT: p->bright = step_pct_(p->bright, dir); break;
        case SET_SDLOG: p->sd_log ^= 1U; break;
        default: return;
    }
    ui->prefs_dirty = true;
    fx_apply_prefs_(p);
    if((id == SET_VOLUME || id == SET_SOUND) && p->sound != 0U) fx_send_(ui, FX_PREVIEW_SOUND);
    if((id == SET_BRIGHT || id == SET_LEDS) && p->leds != 0U) fx_send_(ui, FX_PREVIEW_LED);
}

static void draw_settings_(lk_ui_t *ui)
{
    char value[12];
    header_("SETTINGS", NULL);
    list_window_(ui->set_sel, &ui->set_scroll, SET_COUNT, HINT_ROWS);
    for(uint8_t r = 0; r < HINT_ROWS; ++r)
    {
        const uint8_t i = (uint8_t)(ui->set_scroll + r);
        if(i >= SET_COUNT) break;
        const int16_t y = (int16_t)(ROW_Y0 + r * ROW_STEP);
        text_(4, y, setting_label_(s_settings[i]));
        setting_value_(&ui->prefs, s_settings[i], value, sizeof(value));
        text_right_(121, y, value);
        if(i == ui->set_sel) select_bar_(y);
    }
    poom_arduboy_draw_fast_hline(0, (int16_t)(HINT_Y - 2), LIST_W, WHITE);
    tiny_(2, HINT_Y, setting_hint_(&ui->prefs, s_settings[ui->set_sel]));
    scrollbar_(ui->set_scroll, HINT_ROWS, SET_COUNT);
    (void)footer_("A:CHANGE|<:PREV|B:SAVE");
}

static void draw_(lk_ui_t *ui, uint32_t now)
{
    poom_arduboy_clear();
    poom_arduboy_set_text_size(1);
    switch(ui->screen)
    {
        case SCR_HUB: draw_hub_(ui); break;
        case SCR_LIVE: draw_live_(ui, now); break;
        case SCR_CATEGORY: draw_category_(ui); break;
        case SCR_DETAIL: draw_detail_(ui); break;
        case SCR_HUNT: draw_hunt_(ui); break;
        case SCR_TARGETS: draw_targets_(ui); break;
        case SCR_SETTINGS: draw_settings_(ui); break;
        default: break;
    }
    toast_draw_(ui, now);
    poom_arduboy_display();
}

/* ======================================================================== */
/* Input                                                                    */
/* ======================================================================== */

static uint8_t wrap_(uint8_t v, int delta, uint8_t count)
{
    if(count == 0U) return 0U;
    return (uint8_t)(((int)v + delta + (int)count) % (int)count);
}

/* Returns false when the user leaves THREAT DETECT. */
static bool key_(lk_ui_t *ui, uint8_t button)
{
    const int delta = button == BUTTON_UP ? -1 : button == BUTTON_DOWN ? 1 : 0;
    ui->redraw = true;
    switch(ui->screen)
    {
        case SCR_HUB:
            if(delta != 0) ui->hub_sel = wrap_(ui->hub_sel, delta, HUB_COUNT);
            else if(button == BUTTON_B) return false;
            else if(button == BUTTON_A || button == BUTTON_RIGHT)
            {
                if(ui->hub_sel < LK_MODE_COUNT) scan_start_(ui, ui->hub_sel);
                else if(ui->hub_sel == HUB_TARGETS)
                {
                    ui->screen = SCR_TARGETS;
                    ui->tgt_sel = 0;
                    ui->tgt_scroll = 0;
                }
                else
                {
                    ui->screen = SCR_SETTINGS;
                    ui->set_sel = 0;
                    ui->set_scroll = 0;
                }
            }
            break;

        case SCR_LIVE:
            if(delta != 0) ui->live_sel = wrap_(ui->live_sel, delta, ui->row_count);
            else if(button == BUTTON_B) (void)scan_stop_(ui);
            else if(button == BUTTON_LEFT) sound_toggle_(ui);
            else if(ui->row_count > 0U && ui->live_sel < ui->row_count)
            {
                const uint8_t c = ui->rows[ui->live_sel];
                if(button == BUTTON_A)
                {
                    ui->cat = c;
                    ui->cat_sel = 0;
                    ui->cat_scroll = 0;
                    ui->sel_valid = false;
                    ui->list_count = 0;
                    ui->screen = SCR_CATEGORY;
                    ui->list_poll.force = true;
                    list_refresh_(ui);
                }
                else if(button == BUTTON_RIGHT) hunt_begin_(ui, true, NULL, c);
            }
            break;

        case SCR_CATEGORY:
            if(delta != 0 && ui->list_count > 0)
            {
                ui->cat_sel = wrap_(ui->cat_sel, delta, (uint8_t)ui->list_count);
                ui->sel_transport = ui->list[ui->cat_sel].transport;
                memcpy(ui->sel_addr, ui->list[ui->cat_sel].addr, 6);
                ui->sel_valid = true;
            }
            else if(button == BUTTON_B) ui->screen = SCR_LIVE;
            else if(ui->list_count > 0 && ui->cat_sel < (uint8_t)ui->list_count)
            {
                const lk_device_t *d = &ui->list[ui->cat_sel];
                if(button == BUTTON_A)
                {
                    ui->detail = *d;
                    ui->detail_found = true;
                    ui->detail_poll.force = true;
                    ui->screen = SCR_DETAIL;
                }
                else if(button == BUTTON_RIGHT) hunt_begin_(ui, false, d, d->category);
            }
            break;

        case SCR_DETAIL:
            if(button == BUTTON_B)
            {
                ui->screen = SCR_CATEGORY;
                ui->list_poll.force = true;
            }
            else if(button == BUTTON_A || button == BUTTON_RIGHT)
            {
                const lk_device_t d = ui->detail;
                hunt_begin_(ui, false, &d, d.category);
            }
            break;

        case SCR_HUNT:
            if(button == BUTTON_B) hunt_end_(ui);
            else if(button == BUTTON_LEFT) sound_toggle_(ui);
            else if(button == BUTTON_A)
            {
                ui->hunt.have_peak = false;
                toast_(ui, "PEAK RESET", NULL);
            }
            break;

        case SCR_TARGETS:
        {
            const uint8_t total = (uint8_t)(LK_CAT_COUNT + 2U);
            if(delta != 0) ui->tgt_sel = wrap_(ui->tgt_sel, delta, total);
            else if(button == BUTTON_B)
            {
                prefs_save_(ui);
                ui->screen = SCR_HUB;
            }
            else if(button == BUTTON_A || button == BUTTON_LEFT || button == BUTTON_RIGHT)
            {
                if(ui->tgt_sel == 0U) ui->prefs.mask = LK_CAT_MASK_ALL;
                else if(ui->tgt_sel == 1U) ui->prefs.mask = 0U;
                else ui->prefs.mask ^= LK_CAT_BIT(ui->tgt_sel - 2U);
                ui->prefs_dirty = true;
            }
            break;
        }

        case SCR_SETTINGS:
            if(delta != 0) ui->set_sel = wrap_(ui->set_sel, delta, SET_COUNT);
            else if(button == BUTTON_B)
            {
                prefs_save_(ui);
                ui->screen = SCR_HUB;
            }
            else if(button == BUTTON_A || button == BUTTON_RIGHT) setting_change_(ui, s_settings[ui->set_sel], 1);
            else if(button == BUTTON_LEFT) setting_change_(ui, s_settings[ui->set_sel], -1);
            break;

        default:
            break;
    }
    return true;
}

static void input_cb_(const poom_sbus_msg_t *msg, void *user)
{
    (void)user;
    button_event_msg_t ev;
    if(msg == NULL || msg->len < sizeof(ev)) return;
    memcpy(&ev, msg->data, sizeof(ev));
    if(ev.event == BUTTON_LONG_PRESS_HOLD && (ev.button == BUTTON_UP || ev.button == BUTTON_DOWN))
    {
        /* Held UP/DOWN scrolls, throttled to a readable rate. */
        if((uint32_t)(ev.ts_ms - s_last_repeat_ms) < LK_REPEAT_MS) return;
        s_last_repeat_ms = ev.ts_ms;
    }
    else if(ev.event != BUTTON_SINGLE_CLICK)
    {
        return;
    }
    const lk_key_t key = {.button = ev.button};
    portENTER_CRITICAL(&s_input_lock);
    if(s_input_queue != NULL) (void)xQueueSend(s_input_queue, &key, 0);
    portEXIT_CRITICAL(&s_input_lock);
}

/* ======================================================================== */
/* Lifecycle                                                                */
/* ======================================================================== */

/* Release everything the session owns; publishes the menu resume token. */
static void session_release_(lk_ui_t *ui)
{
    portENTER_CRITICAL(&s_input_lock);
    s_input_queue = NULL;
    portEXIT_CRITICAL(&s_input_lock);
    /* Unsubscribe before the queue goes away. */
    if(ui->subscribed) (void)poom_sbus_unsubscribe_cb("input/button", input_cb_, (void *)s_subscriber);
    ui->subscribed = false;
    if(ui->input != NULL) vQueueDelete(ui->input);
    ui->input = NULL;
    free(ui->list);
    portENTER_CRITICAL(&s_input_lock);
    s_ui = NULL;
    portEXIT_CRITICAL(&s_input_lock);
    free(ui);
    publish_resume_();
}

static void ui_task_(void *arg)
{
    lk_ui_t *ui = arg;
    fx_start_(ui);
    ui->screen = SCR_HUB;
    ui->redraw = true;

    for(;;)
    {
        lk_key_t key;
        bool keep = !s_ui_stop;
        if(keep && xQueueReceive(ui->input, &key, pdMS_TO_TICKS(LK_TICK_MS)) == pdTRUE)
        {
            keep = key_(ui, key.button);
            /* Drain the rest of a burst before redrawing. */
            while(keep && !s_ui_stop && xQueueReceive(ui->input, &key, 0) == pdTRUE) keep = key_(ui, key.button);
        }
        /* Leaving (B on the hub, or a stop request): never while the radio
         * engine still runs, so nothing else can take the radios from it. */
        if((!keep || s_ui_stop) && scan_stop_(ui)) break;
        const uint32_t now = now_ms_();
        poll_(ui, now);
        if(ui->toast_on && !toast_live_(ui, now))
        {
            ui->toast_on = false;   /* clear the box even on a screen that is not animated */
            ui->redraw = true;
        }
        const bool animated = ui->screen == SCR_LIVE || ui->screen == SCR_HUNT || ui->toast_on;
        if(ui->redraw || (animated && (uint32_t)(now - ui->drawn_ms) >= LK_DRAW_MS))
        {
            ui->anim++;
            draw_(ui, now);
            ui->redraw = false;
            ui->drawn_ms = now;
        }
    }

    prefs_save_(ui);
    fx_stop_(ui);
    session_release_(ui);
    vTaskDelete(NULL);
}

bool menu_lookout_is_active(void)
{
    portENTER_CRITICAL(&s_input_lock);
    const bool active = s_ui != NULL;
    portEXIT_CRITICAL(&s_input_lock);
    return active;
}

bool menu_lookout_stop(void)
{
    if(menu_lookout_is_active())
    {
        s_ui_stop = true;
        const uint32_t start = now_ms_();
        while(menu_lookout_is_active() && (uint32_t)(now_ms_() - start) < LK_STOP_WAIT_MS)
            vTaskDelay(pdMS_TO_TICKS(10));
        if(menu_lookout_is_active())
        {
            ESP_LOGE(TAG, "THREAT DETECT did not close in time");
            return false;
        }
    }
    return !lk_engine_running() || lk_engine_stop() == ESP_OK;
}

void menu_lookout_show(void)
{
    if(menu_lookout_is_active()) return;
    lk_ui_t *ui = alloc_psram_(sizeof(*ui));
    if(ui == NULL)
    {
        publish_resume_();
        return;
    }
    ui->list = alloc_psram_(sizeof(lk_device_t) * LK_LIST_CAP);
    ui->input = xQueueCreate(LK_INPUT_DEPTH, sizeof(lk_key_t));
    prefs_load_(&ui->prefs);
    s_ui_stop = false;
    s_last_repeat_ms = 0;
    portENTER_CRITICAL(&s_input_lock);
    s_ui = ui;
    s_input_queue = ui->input;
    portEXIT_CRITICAL(&s_input_lock);
    if(ui->list == NULL || ui->input == NULL)
    {
        session_release_(ui);
        return;
    }
    ui->subscribed = poom_sbus_subscribe_cb("input/button", input_cb_, (void *)s_subscriber);
    if(!ui->subscribed || xTaskCreate(ui_task_, "lookout_ui", LK_UI_STACK, ui, LK_UI_PRIO, NULL) != pdPASS)
    {
        ESP_LOGE(TAG, "cannot start THREAT DETECT");
        session_release_(ui);
    }
}
