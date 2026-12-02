// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 THE POOM

/*
 * ZEN > NFC > NFC-V: ISO 15693 (NFC-V) tag reader, on-device.
 *
 * Present an ISO 15693 tag (ICODE SLIX, Tag-it, ST M24LR, EM4233, ...). The
 * scene runs an inventory, reads system info + every memory block, and shows
 * the UID / geometry and a scrollable hex view of the blocks on the display.
 *
 * Built on the POOM's existing ST25R3916 RF stack, which already polls NFC-V
 * during discovery; the block dump lives in the poom_nfc engine.
 */

#include "menu_nfc_nfcv.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "Arduboy2.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "input_events.h"
#include "poom_sbus.h"

#include "poom_nfc_nfcv.h"

#define POOM_MENU_RESUME_TOPIC "poom/menu/resume"

#define MENU_NFC_NFCV_REFRESH_MS (150U)
#define MENU_NFC_NFCV_STACK (4608U)
#define MENU_NFC_NFCV_PRIO (4U)
#define MENU_NFC_NFCV_SCAN_MS (1500U)

#define HEADER_H (11)
#define VIEW_ROWS (5)   /* block rows visible at once */

#ifndef BTN_A
#define BTN_A (0U)
#endif
#ifndef BTN_B
#define BTN_B (1U)
#endif
#ifndef BTN_UP
#define BTN_UP (4U)
#endif
#ifndef BTN_DOWN
#define BTN_DOWN (5U)
#endif
#ifndef BUTTON_SINGLE_CLICK
#define BUTTON_SINGLE_CLICK (4U)
#endif

typedef enum
{
    NFCV_STATE_IDLE = 0, /* no tag read yet       */
    NFCV_STATE_DONE,     /* tag read, summary     */
    NFCV_STATE_VIEW,     /* scrollable block hex  */
} menu_nfc_nfcv_state_t;

typedef struct
{
    uint8_t button;
    uint8_t event;
} menu_nfc_nfcv_button_msg_t;

static bool s_active = false;
static bool s_exit_requested = false;
static bool s_buttons_subscribed = false;
static TaskHandle_t s_ui_task = NULL;
static QueueHandle_t s_btn_q = NULL;
static char s_sbus_user[] = "menu_nfc_nfcv";

static menu_nfc_nfcv_state_t s_state = NFCV_STATE_IDLE;
static volatile bool s_cancel_requested = false;
static volatile bool s_busy = false;
static char s_status[22] = "READY";
static char s_save_status[22] = ""; /* result of last SAVE, "" if none */
static int s_scroll = 0; /* first visible block in VIEW */

/* Result of the last read. */
static poom_nfc_nfcv_card_t s_card;

static void menu_nfc_nfcv_button_cb_(const poom_sbus_msg_t* msg, void* user_ctx);
static void menu_nfc_nfcv_ui_task_(void* arg);

static void menu_nfc_nfcv_header_(const char* title)
{
    poom_arduboy_set_text_size(1);
    poom_arduboy_set_cursor(2, 2);
    (void)poom_arduboy_print(title);
    poom_arduboy_fill_rect(0, 0, ARDUBOY_WIDTH, HEADER_H, INVERT);
}

static void menu_nfc_nfcv_draw_busy_(const char* line)
{
    poom_arduboy_clear();
    menu_nfc_nfcv_header_("NFC-V READ");
    poom_arduboy_set_cursor(6, 26);
    (void)poom_arduboy_print(line ? line : "Working...");
    poom_arduboy_set_cursor(72, 56);
    (void)poom_arduboy_print(F("B:STOP"));
    poom_arduboy_display();
}

static void menu_nfc_nfcv_draw_progress_(const char* label, uint16_t done,
                                         uint16_t total)
{
    char line[22];
    const int16_t x = 8;
    const int16_t y = 34;
    const int16_t w = ARDUBOY_WIDTH - 16;
    const int16_t h = 8;
    int16_t fill = 0;

    poom_arduboy_clear();
    menu_nfc_nfcv_header_("NFC-V READ");

    poom_arduboy_set_cursor(6, 20);
    (void)poom_arduboy_print(label ? label : "Reading...");

    poom_arduboy_draw_rect(x, y, w, h, WHITE);
    if(total > 0U)
    {
        fill = (int16_t)(((int32_t)(w - 2) * (int32_t)done) / (int32_t)total);
        if(fill > 0)
        {
            poom_arduboy_fill_rect((int16_t)(x + 1), (int16_t)(y + 1), fill,
                                   (int16_t)(h - 2), WHITE);
        }
    }

    (void)snprintf(line, sizeof(line), "%u / %u", (unsigned)done,
                   (unsigned)total);
    poom_arduboy_set_cursor(48, 48);
    (void)poom_arduboy_print(line);
    poom_arduboy_display();
}

static void menu_nfc_nfcv_draw_idle_(void)
{
    poom_arduboy_clear();
    menu_nfc_nfcv_header_("NFC-V READ");
    poom_arduboy_set_cursor(6, 18);
    (void)poom_arduboy_print(F("Present an"));
    poom_arduboy_set_cursor(6, 28);
    (void)poom_arduboy_print(F("ISO 15693 tag."));
    poom_arduboy_set_cursor(6, 42);
    (void)poom_arduboy_print(s_status);
    poom_arduboy_set_cursor(0, 56);
    (void)poom_arduboy_print(F("A:READ"));
    poom_arduboy_set_cursor(85, 56);
    (void)poom_arduboy_print(F("B:BACK"));
    poom_arduboy_display();
}

/* Format an N-byte buffer as upper-case hex (no separators) into dst. */
static void menu_nfc_nfcv_hex_(char* dst, size_t dst_sz, const uint8_t* src,
                               uint16_t n)
{
    static const char hx[] = "0123456789ABCDEF";
    size_t o = 0;
    for(uint16_t i = 0U; (i < n) && ((o + 2U) < dst_sz); i++)
    {
        dst[o++] = hx[(src[i] >> 4) & 0x0FU];
        dst[o++] = hx[src[i] & 0x0FU];
    }
    dst[o] = '\0';
}

static void menu_nfc_nfcv_draw_done_(void)
{
    char line[40];
    char hex[20];

    poom_arduboy_clear();
    menu_nfc_nfcv_header_("NFC-V TAG");

    menu_nfc_nfcv_hex_(hex, sizeof(hex), s_card.uid, POOM_NFCV_UID_LEN);
    (void)snprintf(line, sizeof(line), "UID:%s", hex);
    poom_arduboy_set_cursor(2, 14);
    (void)poom_arduboy_print(line);

    (void)snprintf(line, sizeof(line), "DSFID:%02X AFI:%02X",
                   (unsigned)s_card.dsfid, (unsigned)s_card.afi);
    poom_arduboy_set_cursor(2, 24);
    (void)poom_arduboy_print(line);

    (void)snprintf(line, sizeof(line), "Blks:%u x%uB%s",
                   (unsigned)s_card.block_count, (unsigned)s_card.block_size,
                   s_card.block_truncated ? "*" : "");
    poom_arduboy_set_cursor(2, 34);
    (void)poom_arduboy_print(line);

    if(s_save_status[0] != '\0')
    {
        (void)snprintf(line, sizeof(line), "%s", s_save_status);
    }
    else
    {
        (void)snprintf(line, sizeof(line), "Read %u/%u",
                       (unsigned)s_card.blocks_read,
                       (unsigned)s_card.block_count);
    }
    poom_arduboy_set_cursor(2, 44);
    (void)poom_arduboy_print(line);

    poom_arduboy_set_cursor(0, 56);
    (void)poom_arduboy_print(F("A:VIEW"));
    poom_arduboy_set_cursor(40, 56);
    (void)poom_arduboy_print(F("U:SCAN"));
    poom_arduboy_set_cursor(80, 56);
    (void)poom_arduboy_print(F("D:SAVE"));
    poom_arduboy_set_cursor(122, 56);
    (void)poom_arduboy_print(F("B"));
    poom_arduboy_display();
}

static void menu_nfc_nfcv_draw_view_(void)
{
    char line[40];
    char hex[20];

    poom_arduboy_clear();
    menu_nfc_nfcv_header_("NFC-V BLOCKS");

    const int count = (int)s_card.block_count;
    for(int row = 0; row < VIEW_ROWS; row++)
    {
        const int b = s_scroll + row;
        if(b >= count)
        {
            break;
        }
        if(s_card.block_ok[b])
        {
            menu_nfc_nfcv_hex_(hex, sizeof(hex), s_card.blocks[b],
                               s_card.block_size);
            (void)snprintf(line, sizeof(line), "%03d:%s", b, hex);
        }
        else
        {
            (void)snprintf(line, sizeof(line), "%03d:--", b);
        }
        poom_arduboy_set_cursor(2, (int16_t)(14 + row * 8));
        (void)poom_arduboy_print(line);
    }

    (void)snprintf(line, sizeof(line), "%d-%d/%d",
                   count ? (s_scroll + 1) : 0,
                   (s_scroll + VIEW_ROWS < count) ? (s_scroll + VIEW_ROWS)
                                                  : count,
                   count);
    poom_arduboy_set_cursor(2, 56);
    (void)poom_arduboy_print(line);
    poom_arduboy_set_cursor(96, 56);
    (void)poom_arduboy_print(F("B:BACK"));
    poom_arduboy_display();
}

static bool menu_nfc_nfcv_cancel_cb_(void* user_ctx)
{
    (void)user_ctx;
    return s_cancel_requested;
}

static void menu_nfc_nfcv_progress_cb_(uint16_t completed, uint16_t total,
                                       void* user_ctx)
{
    (void)user_ctx;
    if((completed % 4U) == 0U)
    {
        menu_nfc_nfcv_draw_progress_("Reading blocks...", completed, total);
    }
}

static void menu_nfc_nfcv_save_(void)
{
    char path[96];
    if(s_card.blocks_read == 0U)
    {
        (void)snprintf(s_save_status, sizeof(s_save_status), "NOTHING TO SAVE");
        return;
    }
    menu_nfc_nfcv_draw_busy_("Saving to SD...");
    if(poom_nfc_nfcv_save_dump(&s_card, "/nfc", path, sizeof(path)))
    {
        /* Show just the file name tail to fit the line. */
        const char* name = strrchr(path, '/');
        name = name ? (name + 1) : path;
        (void)snprintf(s_save_status, sizeof(s_save_status), "SAVED %.14s", name);
    }
    else
    {
        (void)snprintf(s_save_status, sizeof(s_save_status), "SAVE FAILED");
    }
}

static void menu_nfc_nfcv_read_(void)
{
    menu_nfc_nfcv_draw_busy_("Scanning...");
    s_cancel_requested = false;
    s_save_status[0] = '\0';

    bool ok = poom_nfc_nfcv_read(&s_card, MENU_NFC_NFCV_SCAN_MS,
                                 menu_nfc_nfcv_cancel_cb_,
                                 menu_nfc_nfcv_progress_cb_, NULL);
    s_scroll = 0;

    if(!ok || !s_card.present)
    {
        (void)snprintf(s_status, sizeof(s_status), "NO NFC-V TAG");
    }
    else if(s_cancel_requested)
    {
        (void)snprintf(s_status, sizeof(s_status), "STOPPED");
    }
    else if(s_card.blocks_read == 0U)
    {
        (void)snprintf(s_status, sizeof(s_status), "UID ONLY");
    }
    else
    {
        (void)snprintf(s_status, sizeof(s_status), "READ %u BLK",
                       (unsigned)s_card.blocks_read);
    }
}

/* Run the read with the busy flag set, then drain queued buttons. */
static void menu_nfc_nfcv_do_read_(void)
{
    s_busy = true;
    menu_nfc_nfcv_read_();
    s_busy = false;
    if(s_btn_q != NULL)
    {
        (void)xQueueReset(s_btn_q);
    }
}

static void menu_nfc_nfcv_button_cb_(const poom_sbus_msg_t* msg, void* user_ctx)
{
    (void)user_ctx;
    if(!s_active || msg == NULL || msg->len < sizeof(button_event_msg_t) ||
       s_btn_q == NULL)
    {
        return;
    }
    button_event_msg_t ev;
    memcpy(&ev, msg->data, sizeof(ev));

    if(s_busy && ev.event == BUTTON_SINGLE_CLICK && ev.button == BTN_B)
    {
        s_cancel_requested = true;
        return;
    }

    menu_nfc_nfcv_button_msg_t qmsg = {.button = ev.button, .event = ev.event};
    (void)xQueueSend(s_btn_q, &qmsg, 0);
}

static void menu_nfc_nfcv_exit_(void)
{
    TaskHandle_t current_task = xTaskGetCurrentTaskHandle();

    s_active = false;
    s_exit_requested = false;

    if(s_ui_task != NULL)
    {
        if(s_ui_task != current_task)
        {
            TaskHandle_t t = s_ui_task;
            s_ui_task = NULL;
            vTaskDelete(t);
        }
        else
        {
            s_ui_task = NULL;
        }
    }

    if(s_buttons_subscribed)
    {
        (void)poom_sbus_unsubscribe_cb("input/button",
                                       menu_nfc_nfcv_button_cb_, s_sbus_user);
        s_buttons_subscribed = false;
    }
    if(s_btn_q != NULL)
    {
        QueueHandle_t q = s_btn_q;
        s_btn_q = NULL;
        vQueueDelete(q);
    }

    const uint8_t token = 1;
    (void)poom_sbus_publish(POOM_MENU_RESUME_TOPIC, &token, sizeof(token), 0);
}

static void menu_nfc_nfcv_scroll_(int delta)
{
    const int count = (int)s_card.block_count;
    int max_first = count - VIEW_ROWS;
    if(max_first < 0)
    {
        max_first = 0;
    }
    s_scroll += delta;
    if(s_scroll < 0)
    {
        s_scroll = 0;
    }
    if(s_scroll > max_first)
    {
        s_scroll = max_first;
    }
}

static void menu_nfc_nfcv_ui_task_(void* arg)
{
    (void)arg;

    s_state = NFCV_STATE_IDLE;
    menu_nfc_nfcv_draw_idle_();

    while(s_active && !s_exit_requested)
    {
        menu_nfc_nfcv_button_msg_t msg;
        if(s_btn_q == NULL ||
           xQueueReceive(s_btn_q, &msg,
                         pdMS_TO_TICKS(MENU_NFC_NFCV_REFRESH_MS)) != pdTRUE)
        {
            continue;
        }
        if(msg.event != BUTTON_SINGLE_CLICK)
        {
            continue;
        }

        if(s_state == NFCV_STATE_IDLE)
        {
            if(msg.button == BTN_A)
            {
                menu_nfc_nfcv_do_read_();
                if(s_card.present)
                {
                    s_state = NFCV_STATE_DONE;
                    menu_nfc_nfcv_draw_done_();
                }
                else
                {
                    menu_nfc_nfcv_draw_idle_();
                }
            }
            else if(msg.button == BTN_B)
            {
                s_exit_requested = true;
            }
        }
        else if(s_state == NFCV_STATE_DONE)
        {
            if(msg.button == BTN_A)
            {
                if(s_card.blocks_read > 0U)
                {
                    s_scroll = 0;
                    s_state = NFCV_STATE_VIEW;
                    menu_nfc_nfcv_draw_view_();
                }
            }
            else if(msg.button == BTN_UP)
            {
                menu_nfc_nfcv_do_read_();
                if(s_card.present)
                {
                    menu_nfc_nfcv_draw_done_();
                }
                else
                {
                    s_state = NFCV_STATE_IDLE;
                    menu_nfc_nfcv_draw_idle_();
                }
            }
            else if(msg.button == BTN_DOWN)
            {
                s_busy = true;
                menu_nfc_nfcv_save_();
                s_busy = false;
                if(s_btn_q != NULL)
                {
                    (void)xQueueReset(s_btn_q);
                }
                menu_nfc_nfcv_draw_done_();
            }
            else if(msg.button == BTN_B)
            {
                s_exit_requested = true;
            }
        }
        else /* NFCV_STATE_VIEW */
        {
            if(msg.button == BTN_UP)
            {
                menu_nfc_nfcv_scroll_(-1);
                menu_nfc_nfcv_draw_view_();
            }
            else if(msg.button == BTN_DOWN)
            {
                menu_nfc_nfcv_scroll_(1);
                menu_nfc_nfcv_draw_view_();
            }
            else if(msg.button == BTN_B)
            {
                s_state = NFCV_STATE_DONE;
                menu_nfc_nfcv_draw_done_();
            }
        }
    }

    menu_nfc_nfcv_exit_();
    vTaskDelete(NULL);
}

void menu_nfc_nfcv_show(void)
{
    s_active = true;
    s_exit_requested = false;
    s_state = NFCV_STATE_IDLE;
    s_scroll = 0;
    memset(&s_card, 0, sizeof(s_card));
    (void)snprintf(s_status, sizeof(s_status), "READY");
    s_save_status[0] = '\0';

    if(!s_buttons_subscribed)
    {
        if(poom_sbus_subscribe_cb("input/button", menu_nfc_nfcv_button_cb_,
                                  s_sbus_user))
        {
            s_buttons_subscribed = true;
        }
        else
        {
            s_active = false;
            const uint8_t token = 1;
            (void)poom_sbus_publish(POOM_MENU_RESUME_TOPIC, &token,
                                    sizeof(token), 0);
            return;
        }
    }

    if(s_btn_q == NULL)
    {
        s_btn_q = xQueueCreate(8, sizeof(menu_nfc_nfcv_button_msg_t));
        if(s_btn_q == NULL)
        {
            s_active = false;
            if(s_buttons_subscribed)
            {
                (void)poom_sbus_unsubscribe_cb(
                    "input/button", menu_nfc_nfcv_button_cb_, s_sbus_user);
                s_buttons_subscribed = false;
            }
            const uint8_t token = 1;
            (void)poom_sbus_publish(POOM_MENU_RESUME_TOPIC, &token,
                                    sizeof(token), 0);
            return;
        }
    }

    if(s_ui_task == NULL)
    {
        if(xTaskCreate(menu_nfc_nfcv_ui_task_, "menu_nfc_nfcv",
                       MENU_NFC_NFCV_STACK, NULL, MENU_NFC_NFCV_PRIO,
                       &s_ui_task) != pdPASS)
        {
            s_ui_task = NULL;
            s_active = false;
            if(s_buttons_subscribed)
            {
                (void)poom_sbus_unsubscribe_cb(
                    "input/button", menu_nfc_nfcv_button_cb_, s_sbus_user);
                s_buttons_subscribed = false;
            }
            if(s_btn_q != NULL)
            {
                QueueHandle_t q = s_btn_q;
                s_btn_q = NULL;
                vQueueDelete(q);
            }
            const uint8_t token = 1;
            (void)poom_sbus_publish(POOM_MENU_RESUME_TOPIC, &token,
                                    sizeof(token), 0);
        }
    }
}
