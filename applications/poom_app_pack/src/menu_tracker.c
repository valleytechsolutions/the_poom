// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

#include "menu_tracker.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "Arduboy2.h"
#include "button_driver.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "input_events.h"
#include "poom_ble_tracker.h"
#include "poom_secrets_store.h"
#include "poom_sbus.h"
#include "poom_ui_keyboard.h"

#define POOM_MENU_RESUME_TOPIC "poom/menu/resume"

#define MENU_TRACKER_MAX_ITEMS (12)
#define MENU_TRACKER_MAC_LEN (6U)
#define MENU_TRACKER_NAME_BUF_LEN (24)
#define MENU_TRACKER_SCAN_REFRESH_MS (1200U)

#define VISIBLE_ROWS (4)
#define LIST_Y0 (14)
#define ROW_STEP (10)
#define ROW_HILITE_H (9)

#ifndef BUTTON_SINGLE_CLICK
#define BUTTON_SINGLE_CLICK 4
#endif

static poom_ble_tracker_profile_t* tracker_list = NULL;
static char (*name_buf)[MENU_TRACKER_NAME_BUF_LEN] = NULL;

static int s_tracker_count = 0;
static int selected_index = 0;
static int s_scroll = 0;
static volatile bool showing_detail = false;
static volatile int s_detail_index = -1;

static bool s_secrets_ready = false;

static bool s_editing_alias = false;
static poom_ui_keyboard_t s_alias_keyboard;
static char s_alias_edit_buf[MENU_TRACKER_NAME_BUF_LEN] = {0};

static bool tracker_buttons_subscribed = false;
static bool s_tracker_menu_active = false;
static volatile bool s_tracker_exit_requested = false;
static volatile bool s_tracker_scan_dirty = false;
static volatile bool s_tracker_input_dirty = false;
static TaskHandle_t s_tracker_ui_task = NULL;

/* tracker_list/name_buf/s_tracker_count are written from the BT callback
 * task: every access goes through this lock (copy in/out, no work inside).
 * Aliases (NVS) are resolved lazily by the UI task (s_alias_pending). */
static portMUX_TYPE s_tracker_mux = portMUX_INITIALIZER_UNLOCKED;
static bool s_alias_pending[MENU_TRACKER_MAX_ITEMS];
/* Alias keyboard enter/save requested by the button callback, handled
 * (NVS load/save + drawing) by tracker_ui_task_. */
static volatile bool s_req_alias_enter = false;
static volatile bool s_req_alias_save = false;
static bool s_tracker_start_failed = false;

static void on_button_tracker(const poom_sbus_msg_t* msg, void* user);
static void tracker_request_render_from_scan_(void);
static void tracker_request_render_from_input_(void);
static void tracker_ui_task_(void* arg);
static int tracker_find_index_by_mac_(const uint8_t mac_address[MENU_TRACKER_MAC_LEN]);
static void tracker_alias_record_id_(char *out_id, size_t out_id_len, const poom_ble_tracker_profile_t *tracker);
static bool tracker_alias_load_(const poom_ble_tracker_profile_t *tracker, char *out_alias, size_t out_alias_len);
static void tracker_alias_save_(const poom_ble_tracker_profile_t *tracker, const char *alias);
static bool tracker_alloc_buffers_(void);
static void tracker_free_buffers_(void);
static void tracker_draw_start_error_(const char* line1, const char* line2);

/**
 * @brief Internal helper for `tracker_alloc_buffers`.
 *
 * @return bool
 */
static bool tracker_alloc_buffers_(void)
{
    tracker_free_buffers_();

    poom_ble_tracker_profile_t *list = calloc(MENU_TRACKER_MAX_ITEMS, sizeof(*list));
    char (*names)[MENU_TRACKER_NAME_BUF_LEN] = calloc(MENU_TRACKER_MAX_ITEMS, sizeof(*names));
    if ((list == NULL) || (names == NULL))
    {
        free(list);
        free(names);
        return false;
    }

    portENTER_CRITICAL(&s_tracker_mux);
    tracker_list = list;
    name_buf = names;
    s_tracker_count = 0;
    memset(s_alias_pending, 0, sizeof(s_alias_pending));
    portEXIT_CRITICAL(&s_tracker_mux);

    return true;
}

/**
 * @brief Internal helper for `tracker_free_buffers`.
 *
 * @return void
 */
static void tracker_free_buffers_(void)
{
    char (*names)[MENU_TRACKER_NAME_BUF_LEN];
    poom_ble_tracker_profile_t *list;

    portENTER_CRITICAL(&s_tracker_mux);
    names = name_buf;
    list = tracker_list;
    name_buf = NULL;
    tracker_list = NULL;
    s_tracker_count = 0;
    portEXIT_CRITICAL(&s_tracker_mux);

    free(names);
    free(list);
}

/**
 * @brief Draws the current menu state.
 *
 * @param[in] line1 Parameter passed to the helper.
 * @param[in] line2 Parameter passed to the helper.
 * @return void
 */
static void tracker_draw_start_error_(const char* line1, const char* line2)
{
    poom_arduboy_clear();
    poom_arduboy_set_text_size(1);

    poom_arduboy_set_cursor(26, 2);
    (void)poom_arduboy_print(F("BLE TRACKERS"));
    poom_arduboy_fill_rect(0, 0, ARDUBOY_WIDTH, 11, INVERT);

    poom_arduboy_set_cursor(10, 24);
    (void)poom_arduboy_print((line1 != NULL) ? line1 : "");
    poom_arduboy_set_cursor(10, 34);
    (void)poom_arduboy_print((line2 != NULL) ? line2 : "");

    poom_arduboy_display();
}

/**
 * @brief Releases internal state before leaving this menu.
 *
 * @return void
 */
static void tracker_exit_(void)
{
    TaskHandle_t current_task = xTaskGetCurrentTaskHandle();

    s_tracker_menu_active = false;
    s_tracker_exit_requested = false;
    s_tracker_scan_dirty = false;
    s_tracker_input_dirty = false;
    s_editing_alias = false;
    s_req_alias_enter = false;
    s_req_alias_save = false;
    s_secrets_ready = false;
    showing_detail = false;
    s_detail_index = -1;

    if (tracker_buttons_subscribed)
    {
        (void)poom_sbus_unsubscribe_cb("input/button", on_button_tracker, "menu_tracker");
        tracker_buttons_subscribed = false;
    }

    poom_ble_tracker_register_scan_callback(NULL);
    poom_ble_tracker_stop();
    tracker_free_buffers_();

    if (s_tracker_ui_task != NULL)
    {
        if (s_tracker_ui_task != current_task)
        {
            TaskHandle_t ui_task = s_tracker_ui_task;
            s_tracker_ui_task = NULL;
            vTaskDelete(ui_task);
        }
        else
        {
            s_tracker_ui_task = NULL;
        }
    }

    const uint8_t token = 1;
    (void)poom_sbus_publish(POOM_MENU_RESUME_TOPIC, &token, sizeof(token), 0);
}

/**
 * @brief Renders the current menu state.
 *
 * @return void
 */
static void tracker_request_render_from_scan_(void)
{
    s_tracker_scan_dirty = true;
}

/**
 * @brief Renders the current menu state.
 *
 * @return void
 */
static void tracker_request_render_from_input_(void)
{
    s_tracker_input_dirty = true;
}

/**
 * @brief Draws the current menu state.
 *
 * @return void
 */
static void tracker_draw_waiting_(void)
{
    if (s_tracker_start_failed)
    {
        tracker_draw_start_error_("BLE start", "failed (B:exit)");
        return;
    }

    poom_arduboy_clear();
    poom_arduboy_set_text_size(1);

    poom_arduboy_set_cursor(26, 2);
    (void)poom_arduboy_print(F("BLE TRACKERS"));

    poom_arduboy_fill_rect(0, 0, ARDUBOY_WIDTH, 11, INVERT);

    poom_arduboy_set_cursor(22, 28);
    (void)poom_arduboy_print(F("Scanning..."));

    poom_arduboy_set_cursor(72, 56);
    (void)poom_arduboy_print(F("B:EXIT"));

    poom_arduboy_display();
}

/**
 * @brief Renders the current menu state.
 *
 * @return void
 */
static void tracker_render_list_(void)
{
    int count;

    portENTER_CRITICAL(&s_tracker_mux);
    count = s_tracker_count;
    portEXIT_CRITICAL(&s_tracker_mux);

    if (selected_index > (count - 1))
    {
        selected_index = (count - 1);
    }
    if (selected_index < 0)
    {
        selected_index = 0;
    }

    if (selected_index < s_scroll)
    {
        s_scroll = selected_index;
    }
    if (selected_index >= (s_scroll + VISIBLE_ROWS))
    {
        s_scroll = selected_index - VISIBLE_ROWS + 1;
    }

    int max_scroll = count - VISIBLE_ROWS;
    if (max_scroll < 0)
    {
        max_scroll = 0;
    }
    if (s_scroll < 0)
    {
        s_scroll = 0;
    }
    if (s_scroll > max_scroll)
    {
        s_scroll = max_scroll;
    }

    poom_arduboy_clear();
    poom_arduboy_set_text_size(1);

    poom_arduboy_set_cursor(26, 2);
    (void)poom_arduboy_print(F("BLE TRACKERS"));
    poom_arduboy_fill_rect(0, 0, ARDUBOY_WIDTH, 11, INVERT);

    poom_arduboy_set_cursor(0, 56);
    (void)poom_arduboy_print(F("A:DETAIL"));
    poom_arduboy_set_cursor(72, 56);
    (void)poom_arduboy_print(F("B:EXIT"));

    for (int row = 0; row < VISIBLE_ROWS; row++)
    {
        const int idx = s_scroll + row;
        if (idx >= count)
        {
            break;
        }

        const int16_t y = (int16_t)(LIST_Y0 + row * ROW_STEP);

        char name_copy[MENU_TRACKER_NAME_BUF_LEN] = {0};
        int rssi = 0;
        portENTER_CRITICAL(&s_tracker_mux);
        if ((name_buf != NULL) && (tracker_list != NULL) && (idx < s_tracker_count))
        {
            memcpy(name_copy, name_buf[idx], sizeof(name_copy) - 1U);
            rssi = tracker_list[idx].rssi;
        }
        portEXIT_CRITICAL(&s_tracker_mux);

        char name_line[16];
        (void)snprintf(name_line, sizeof(name_line), "%.14s", name_copy);

        poom_arduboy_set_cursor(2, y);
        (void)poom_arduboy_print(name_line);

        char rssi_small[10];
        (void)snprintf(rssi_small, sizeof(rssi_small), "%ddBm", rssi);
        poom_arduboy_set_cursor(83, y);
        (void)poom_arduboy_print(rssi_small);

        if (idx == selected_index)
        {
            poom_arduboy_fill_rect(0, (int16_t)(y - 1), ARDUBOY_WIDTH, ROW_HILITE_H, INVERT);
        }
    }

    if (s_scroll > 0)
    {
        poom_arduboy_fill_triangle(124, (int16_t)(LIST_Y0 - 3), 120, (int16_t)(LIST_Y0 + 1), 127, (int16_t)(LIST_Y0 + 1), WHITE);
    }
    if (s_scroll < max_scroll)
    {
        const int16_t y = (int16_t)(LIST_Y0 + (VISIBLE_ROWS - 1) * ROW_STEP + 6);
        poom_arduboy_fill_triangle(120, y, 127, y, 124, (int16_t)(y + 4), WHITE);
    }

    poom_arduboy_display();
}

/**
 * @brief Renders the current menu state.
 *
 * @param[in] t Parameter passed to the helper.
 * @return void
 */
static void tracker_render_detail_(const poom_ble_tracker_profile_t* t, const char *display_name, int count)
{
    if ((t == NULL) || (!t->is_tracker))
    {
        tracker_draw_waiting_();
        return;
    }

    char line0[22];
    char line1[22];
    char line2[22];
    char line3[22];
    char line4[22];

    const char* name =
        ((display_name != NULL) && (display_name[0] != '\0')) ? display_name :
        ((t->name && t->name[0]) ? t->name : "Unknown");
    const char* vendor = (t->vendor && t->vendor[0]) ? t->vendor : "Tracker";

    (void)snprintf(line0, sizeof(line0), "%.21s", name);
    (void)snprintf(line1, sizeof(line1), "%.21s", vendor);
    (void)snprintf(line2, sizeof(line2), "d=%.2fm", (double)t->distance_m);
    (void)snprintf(line3, sizeof(line3), "RSSI=%ddBm", t->rssi);
    (void)snprintf(line4,
                   sizeof(line4),
                   "MAC:%02X:%02X:%02X:%02X:%02X:%02X",
                   t->mac_address[5],
                   t->mac_address[4],
                   t->mac_address[3],
                   t->mac_address[2],
                   t->mac_address[1],
                   t->mac_address[0]);

    poom_arduboy_clear();
    poom_arduboy_set_text_size(1);

    poom_arduboy_set_cursor(36, 2);
    (void)poom_arduboy_print(F("DETAIL"));

    char idx_buf[24];
    (void)snprintf(idx_buf, sizeof(idx_buf), "%d/%d", selected_index + 1, count);
    poom_arduboy_set_cursor(92, 2);
    (void)poom_arduboy_print(idx_buf);

    poom_arduboy_fill_rect(0, 0, ARDUBOY_WIDTH, 11, INVERT);

    poom_arduboy_set_cursor(0, 14);
    (void)poom_arduboy_print(line0);

    poom_arduboy_set_cursor(0, 22);
    (void)poom_arduboy_print(line1);

    poom_arduboy_set_cursor(0, 30);
    (void)poom_arduboy_print(line2);

    poom_arduboy_set_cursor(0, 38);
    (void)poom_arduboy_print(line3);

    poom_arduboy_set_cursor(0, 46);
    (void)poom_arduboy_print(line4);

    poom_arduboy_set_cursor(0, 56);
    (void)poom_arduboy_print(F("A:NAME"));
    poom_arduboy_set_cursor(72, 56);
    (void)poom_arduboy_print(F("B:BACK"));

    poom_arduboy_display();
}

/**
 * @brief Internal helper for `tracker_alias_hash_bytes`.
 *
 * @param[in] hash Parameter passed to the helper.
 * @param[in] data Parameter passed to the helper.
 * @param[in] data_len Parameter passed to the helper.
 * @return uint64_t
 */
static uint64_t tracker_alias_hash_bytes_(uint64_t hash, const uint8_t *data, size_t data_len)
{
    if ((data == NULL) || (data_len == 0U))
    {
        return hash;
    }

    for (size_t i = 0; i < data_len; ++i)
    {
        hash ^= (uint64_t)data[i];
        hash *= 1099511628211ULL;
    }

    return hash;
}

/**
 * @brief Internal helper for `tracker_alias_record_id`.
 *
 * @param[in] out_id Parameter passed to the helper.
 * @param[in] out_id_len Parameter passed to the helper.
 * @param[in] tracker Parameter passed to the helper.
 * @return void
 */
static void tracker_alias_record_id_(char *out_id, size_t out_id_len, const poom_ble_tracker_profile_t *tracker)
{
    uint64_t hash = 1469598103934665603ULL;
    uint8_t normalized_adv[sizeof(tracker->adv_data)] = {0};
    size_t normalized_adv_len = 0U;

    if ((out_id == NULL) || (out_id_len == 0U) || (tracker == NULL))
    {
        return;
    }

    hash = tracker_alias_hash_bytes_(hash, (const uint8_t *)"ble_trk_alias_v2", sizeof("ble_trk_alias_v2") - 1U);

    if (tracker->name != NULL)
    {
        hash = tracker_alias_hash_bytes_(hash, (const uint8_t *)tracker->name, strlen(tracker->name));
    }

    if (tracker->vendor != NULL)
    {
        hash = tracker_alias_hash_bytes_(hash, (const uint8_t *)tracker->vendor, strlen(tracker->vendor));
    }

    normalized_adv_len = tracker->adv_data_length;
    if (normalized_adv_len > sizeof(normalized_adv))
    {
        normalized_adv_len = sizeof(normalized_adv);
    }

    if (normalized_adv_len > 0U)
    {
        (void)memcpy(normalized_adv, tracker->adv_data, normalized_adv_len);

        if ((tracker->vendor != NULL) && (strcmp(tracker->vendor, "Apple") == 0))
        {
            if (normalized_adv_len > 6U)
            {
                normalized_adv[6] = 0U;
            }
            normalized_adv[normalized_adv_len - 1U] = 0U;
        }

        hash = tracker_alias_hash_bytes_(hash, normalized_adv, normalized_adv_len);
    }

    (void)snprintf(out_id, out_id_len, "ble_trk_alias/%016llX", (unsigned long long)hash);
}

/**
 * @brief Loads internal data used by this menu module.
 *
 * @param[in] tracker Parameter passed to the helper.
 * @param[in] out_alias Parameter passed to the helper.
 * @param[in] out_alias_len Parameter passed to the helper.
 * @return bool
 */
static bool tracker_alias_load_(const poom_ble_tracker_profile_t *tracker, char *out_alias, size_t out_alias_len)
{
    char id[64];
    void *blob = NULL;
    size_t blob_len = 0U;

    if ((tracker == NULL) || (out_alias == NULL) || (out_alias_len == 0U))
    {
        return false;
    }

    out_alias[0] = '\0';

    if (!s_secrets_ready)
    {
        return false;
    }

    tracker_alias_record_id_(id, sizeof(id), tracker);

    if (poom_secrets_get_record_blob_alloc(id, &blob, &blob_len) != ESP_OK)
    {
        return false;
    }

    if ((blob == NULL) || (blob_len == 0U))
    {
        free(blob);
        return false;
    }

    size_t copy_len = blob_len;
    if (copy_len >= out_alias_len)
    {
        copy_len = out_alias_len - 1U;
    }

    (void)memcpy(out_alias, blob, copy_len);
    out_alias[copy_len] = '\0';
    free(blob);
    return (out_alias[0] != '\0');
}

/**
 * @brief Saves internal data used by this menu module.
 *
 * @param[in] tracker Parameter passed to the helper.
 * @param[in] alias Parameter passed to the helper.
 * @return void
 */
static void tracker_alias_save_(const poom_ble_tracker_profile_t *tracker, const char *alias)
{
    char id[64];
    size_t len;

    if ((tracker == NULL) || (alias == NULL) || (!s_secrets_ready))
    {
        return;
    }

    tracker_alias_record_id_(id, sizeof(id), tracker);

    if (alias[0] == '\0')
    {
        (void)poom_secrets_erase_record(id);
        return;
    }

    len = strnlen(alias, MENU_TRACKER_NAME_BUF_LEN - 1U);
    (void)poom_secrets_set_record_blob(id, alias, len + 1U);
}

/**
 * @brief Internal helper for `tracker_find_index_by_mac`.
 *
 * @param[in] mac_address Parameter passed to the helper.
 * @return int
 */
static int tracker_find_index_by_mac_(const uint8_t mac_address[MENU_TRACKER_MAC_LEN])
{
    for (int i = 0; i < s_tracker_count; ++i)
    {
        if (memcmp(tracker_list[i].mac_address, mac_address, MENU_TRACKER_MAC_LEN) == 0)
        {
            return i;
        }
    }

    return -1;
}

/**
 * @brief Copies a display name into a name slot (no formatting; may run
 *        with the tracker lock held).
 */
static void tracker_set_name_locked_(int index, const char *name)
{
    const char *src = ((name != NULL) && (name[0] != '\0')) ? name : "(unknown)";
    size_t n = strnlen(src, MENU_TRACKER_NAME_BUF_LEN - 1U);

    memcpy(name_buf[index], src, n);
    name_buf[index][n] = '\0';
}

/**
 * @brief Takes a copy of one tracker record and its display name.
 *
 * @return true when the index is valid.
 */
static bool tracker_snapshot_(int index,
                              poom_ble_tracker_profile_t *out_record,
                              char *out_name,
                              size_t out_name_len,
                              int *out_count)
{
    bool ok = false;

    portENTER_CRITICAL(&s_tracker_mux);
    if (out_count != NULL)
    {
        *out_count = s_tracker_count;
    }
    if ((tracker_list != NULL) && (name_buf != NULL) && (index >= 0) && (index < s_tracker_count))
    {
        *out_record = tracker_list[index];
        if ((out_name != NULL) && (out_name_len > 0U))
        {
            size_t n = strnlen(name_buf[index], out_name_len - 1U);
            memcpy(out_name, name_buf[index], n);
            out_name[n] = '\0';
        }
        ok = true;
    }
    portEXIT_CRITICAL(&s_tracker_mux);

    return ok;
}

/**
 * @brief Loads stored aliases (NVS) for newly seen trackers. UI task only.
 *
 * @return true when a name changed.
 */
static bool tracker_resolve_aliases_(void)
{
    bool changed = false;

    for (int i = 0; i < MENU_TRACKER_MAX_ITEMS; i++)
    {
        poom_ble_tracker_profile_t rec;
        bool pending = false;

        portENTER_CRITICAL(&s_tracker_mux);
        if ((tracker_list != NULL) && (i < s_tracker_count) && s_alias_pending[i])
        {
            s_alias_pending[i] = false;
            rec = tracker_list[i];
            pending = true;
        }
        portEXIT_CRITICAL(&s_tracker_mux);

        if (!pending)
        {
            continue;
        }

        char alias[MENU_TRACKER_NAME_BUF_LEN] = {0};
        if (!tracker_alias_load_(&rec, alias, sizeof(alias)))
        {
            continue;
        }

        portENTER_CRITICAL(&s_tracker_mux);
        if ((name_buf != NULL) && (tracker_list != NULL) && (i < s_tracker_count) &&
            (memcmp(tracker_list[i].mac_address, rec.mac_address, MENU_TRACKER_MAC_LEN) == 0))
        {
            tracker_set_name_locked_(i, alias);
            changed = true;
        }
        portEXIT_CRITICAL(&s_tracker_mux);
    }

    return changed;
}

/**
 * @brief Opens the alias keyboard for the tracker in the detail view.
 *        UI task only (NVS load + drawing).
 */
static void tracker_enter_alias_edit_(void)
{
    poom_ble_tracker_profile_t rec;

    if (!showing_detail || !tracker_snapshot_(s_detail_index, &rec, NULL, 0U, NULL) || !rec.is_tracker)
    {
        return;
    }

    (void)memset(s_alias_edit_buf, 0, sizeof(s_alias_edit_buf));
    (void)tracker_alias_load_(&rec, s_alias_edit_buf, sizeof(s_alias_edit_buf));

    poom_ui_keyboard_init(&s_alias_keyboard, s_alias_edit_buf, sizeof(s_alias_edit_buf),
                          (rec.name && rec.name[0]) ? rec.name : "Tracker");
    s_editing_alias = true;
}

/**
 * @brief Saves the edited alias and updates the list name. UI task only.
 */
static void tracker_save_alias_edit_(void)
{
    poom_ble_tracker_profile_t rec;
    const int idx = s_detail_index;

    if (!tracker_snapshot_(idx, &rec, NULL, 0U, NULL))
    {
        return;
    }

    tracker_alias_save_(&rec, s_alias_edit_buf);

    portENTER_CRITICAL(&s_tracker_mux);
    if ((name_buf != NULL) && (tracker_list != NULL) && (idx >= 0) && (idx < s_tracker_count) &&
        (memcmp(tracker_list[idx].mac_address, rec.mac_address, MENU_TRACKER_MAC_LEN) == 0))
    {
        tracker_set_name_locked_(idx, (s_alias_edit_buf[0] != '\0') ? s_alias_edit_buf : rec.name);
    }
    portEXIT_CRITICAL(&s_tracker_mux);
}

/**
 * @brief Draws whichever screen is current. UI task only.
 */
static void tracker_render_current_(void)
{
    int count = 0;

    if (s_editing_alias)
    {
        poom_ui_keyboard_draw(&s_alias_keyboard);
        return;
    }

    if (showing_detail && (s_detail_index >= 0))
    {
        poom_ble_tracker_profile_t rec;
        char name[MENU_TRACKER_NAME_BUF_LEN] = {0};
        const bool ok = tracker_snapshot_(s_detail_index, &rec, name, sizeof(name), &count);
        tracker_render_detail_(ok ? &rec : NULL, name, count);
        return;
    }

    portENTER_CRITICAL(&s_tracker_mux);
    count = s_tracker_count;
    portEXIT_CRITICAL(&s_tracker_mux);

    if (count > 0)
    {
        tracker_render_list_();
    }
    else
    {
        tracker_draw_waiting_();
    }
}

/**
 * @brief Runs the internal task for this menu module.
 *
 * @param[in] arg Parameter passed to the helper.
 * @return void
 */
static void tracker_ui_task_(void* arg)
{
    TickType_t last_scan_render_tick = 0;

    (void)arg;

    while (s_tracker_menu_active)
    {
        if (s_tracker_exit_requested)
        {
            tracker_exit_();
            break;
        }

        if (s_req_alias_save)
        {
            s_req_alias_save = false;
            tracker_save_alias_edit_();
            s_tracker_input_dirty = true;
        }

        if (s_req_alias_enter)
        {
            s_req_alias_enter = false;
            tracker_enter_alias_edit_();
            s_tracker_input_dirty = true;
        }

        if (tracker_resolve_aliases_())
        {
            s_tracker_scan_dirty = true;
        }

        if (s_tracker_input_dirty)
        {
            s_tracker_input_dirty = false;
            tracker_render_current_();
            last_scan_render_tick = xTaskGetTickCount();
        }
        else if (s_tracker_scan_dirty &&
                 ((last_scan_render_tick == 0) ||
                  ((xTaskGetTickCount() - last_scan_render_tick) >= pdMS_TO_TICKS(MENU_TRACKER_SCAN_REFRESH_MS))))
        {
            s_tracker_scan_dirty = false;
            tracker_render_current_();
            last_scan_render_tick = xTaskGetTickCount();
        }

        vTaskDelay(pdMS_TO_TICKS(100));
    }

    if (s_tracker_ui_task != NULL)
    {
        s_tracker_ui_task = NULL;
    }
    vTaskDelete(NULL);
}

/**
 * @brief Handles button events for this menu module.
 *
 * @param[in] msg Parameter passed to the helper.
 * @param[in] user Parameter passed to the helper.
 * @return void
 */
static void on_button_tracker(const poom_sbus_msg_t* msg, void* user)
{
    (void)user;

    if (!msg || msg->len < sizeof(button_event_msg_t))
    {
        return;
    }

    button_event_msg_t ev;
    memcpy(&ev, msg->data, sizeof(ev));
    if (ev.event != BUTTON_SINGLE_CLICK)
    {
        return;
    }

    if (showing_detail)
    {
        if (s_editing_alias)
        {
            if (ev.button == BUTTON_B)
            {
                s_editing_alias = false;
                tracker_request_render_from_input_();
                return;
            }

            poom_ui_keyboard_action_t action = poom_ui_keyboard_handle_button(&s_alias_keyboard, ev.button);
            if (action == POOM_UI_KEYBOARD_ACTION_ACCEPT)
            {
                /* NVS save + redraw happen in tracker_ui_task_. */
                s_editing_alias = false;
                s_req_alias_save = true;
            }

            tracker_request_render_from_input_();
            return;
        }

        if (ev.button == BUTTON_B)
        {
            showing_detail = false;
            s_detail_index = -1;
            tracker_request_render_from_input_();
        }
        else if ((ev.button == BUTTON_A) && !s_req_alias_save)
        {
            s_req_alias_enter = true;
        }
        return;
    }

    int count;
    portENTER_CRITICAL(&s_tracker_mux);
    count = s_tracker_count;
    portEXIT_CRITICAL(&s_tracker_mux);

    if (count == 0)
    {
        if (ev.button == BUTTON_B)
        {
            s_tracker_exit_requested = true;
        }
        return;
    }

    if (ev.button == BUTTON_B)
    {
        s_tracker_exit_requested = true;
        return;
    }
    else if ((ev.button == BUTTON_UP) && (selected_index > 0))
    {
        selected_index--;
    }
    else if ((ev.button == BUTTON_DOWN) && (selected_index < (count - 1)))
    {
        selected_index++;
    }
    else if (ev.button == BUTTON_A)
    {
        s_detail_index = selected_index;
        showing_detail = true;
        tracker_request_render_from_input_();
        return;
    }

    tracker_request_render_from_input_();
}

/**
 * @brief Handles the current menu action.
 *
 * @param[in] record Parameter passed to the helper.
 * @return void
 */
static void module_handle_trackers(poom_ble_tracker_profile_t record)
{
    /* Runs on the BT callback task: copy the record under the lock only.
     * No NVS (aliases are resolved by the UI task) and no drawing. */
    bool updated = false;

    if (!record.is_tracker)
    {
        return;
    }

    portENTER_CRITICAL(&s_tracker_mux);
    if ((tracker_list != NULL) && (name_buf != NULL))
    {
        int index = tracker_find_index_by_mac_(record.mac_address);
        if (index >= 0)
        {
            tracker_list[index] = record;
            updated = true;
        }
        else if (s_tracker_count < MENU_TRACKER_MAX_ITEMS)
        {
            index = s_tracker_count;
            tracker_list[index] = record;
            tracker_set_name_locked_(index, record.name);
            s_alias_pending[index] = true;
            s_tracker_count++;
            updated = true;
        }
    }
    portEXIT_CRITICAL(&s_tracker_mux);

    if (updated)
    {
        tracker_request_render_from_scan_();
    }
}

void app_tracker_menu(void)
{
    s_tracker_count = 0;
    selected_index = 0;
    s_scroll = 0;
    showing_detail = false;
    s_detail_index = -1;
    s_editing_alias = false;
    s_req_alias_enter = false;
    s_req_alias_save = false;
    s_tracker_start_failed = false;

    s_tracker_menu_active = true;
    s_tracker_exit_requested = false;
    s_tracker_scan_dirty = false;
    s_tracker_input_dirty = true;

    if (!tracker_alloc_buffers_())
    {
        s_tracker_menu_active = false;
        s_tracker_exit_requested = false;
        s_tracker_scan_dirty = false;
        s_tracker_input_dirty = false;
        tracker_draw_start_error_("No memory", "Try again");
        vTaskDelay(pdMS_TO_TICKS(1200));
        const uint8_t token = 1;
        (void)poom_sbus_publish(POOM_MENU_RESUME_TOPIC, &token, sizeof(token), 0);
        return;
    }

    if (!tracker_buttons_subscribed)
    {
        (void)poom_sbus_subscribe_cb("input/button", on_button_tracker, "menu_tracker");
        tracker_buttons_subscribed = true;
    }

    s_secrets_ready = (poom_secrets_init() == ESP_OK);

    poom_ble_tracker_register_scan_callback(module_handle_trackers);

    if (!poom_ble_tracker_is_active())
    {
        /* M19: surface a BLE start failure instead of "Scanning..." forever. */
        s_tracker_start_failed = (poom_ble_tracker_start() != ESP_OK);
    }

    if (s_tracker_ui_task == NULL)
    {
        if (xTaskCreate(tracker_ui_task_,
                        "menu_tracker_ui",
                        4096,
                        NULL,
                        5,
                        &s_tracker_ui_task) != pdPASS)
        {
            s_tracker_ui_task = NULL;
            tracker_draw_start_error_("Task create", "failed");
            vTaskDelay(pdMS_TO_TICKS(1200));
            tracker_exit_();
        }
    }
}
