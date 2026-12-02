// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 THE POOM

/*
 * ZEN > NFC > MAGIC: MIFARE Classic magic-card (gen1a) cloning, on-device.
 *
 * Step 1 READ: present the source card; a dictionary attack recovers its keys
 *   and the whole card is read into RAM.
 * Step 2 WRITE: present a gen1a magic card; the backdoor opens it and every
 *   block that was read (UID block 0 included) is written, then verified.
 *
 * Built on the POOM's existing poom_nfc RF stack + the gen1a primitives in
 * poom_nfc_mifare_classic; no CLI needed.
 */

#include "menu_nfc_magic.h"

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

#include "poom_nfc_card_ident.h"
#include "poom_nfc_cards.h"
#include "poom_nfc_controller.h"
#include "poom_nfc_dict.h"
#include "poom_nfc_dump.h"
#include "poom_nfc_magic.h"
#include "poom_nfc_mifare_classic.h"

#define POOM_MENU_RESUME_TOPIC "poom/menu/resume"

#define MENU_NFC_MAGIC_REFRESH_MS (150U)
#define MENU_NFC_MAGIC_STACK (4608U)
#define MENU_NFC_MAGIC_PRIO (4U)
#define MENU_NFC_MAGIC_SCAN_MS (1500U)
#define MENU_NFC_MAGIC_SD_DICT_FILE "mf_classic_dict.dic"
#define MENU_NFC_MAGIC_MAX_BLOCKS (256U) /* up to 4K */

#define HEADER_H (11)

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
    MAGIC_STATE_IDLE = 0,   /* no source read yet            */
    MAGIC_STATE_SRC_DONE,   /* source read into RAM          */
    MAGIC_STATE_WRITE_DONE, /* magic card written + verified */
} menu_nfc_magic_state_t;

typedef struct
{
    uint8_t button;
    uint8_t event;
} menu_nfc_magic_button_msg_t;

static bool s_active = false;
static bool s_exit_requested = false;
static bool s_rf_live = false;
static bool s_buttons_subscribed = false;
static TaskHandle_t s_ui_task = NULL;
static QueueHandle_t s_btn_q = NULL;
static char s_sbus_user[] = "menu_nfc_magic";

static menu_nfc_magic_state_t s_state = MAGIC_STATE_IDLE;
static volatile bool s_cancel_requested = false;
static volatile bool s_busy = false; /* a long read/write op is running */
static char s_status[22] = "READY";
static char s_card_name[12] = "";

/* Source-card image held between the READ and WRITE steps. */
static uint8_t s_image[MENU_NFC_MAGIC_MAX_BLOCKS][16];
static bool s_block_ok[MENU_NFC_MAGIC_MAX_BLOCKS];
static uint16_t s_block_count = 0U;
static uint16_t s_blocks_read = 0U;
static uint16_t s_blocks_written = 0U;
static bool s_verify_ok = false;

static void menu_nfc_magic_button_cb_(const poom_sbus_msg_t* msg, void* user_ctx);
static void menu_nfc_magic_ui_task_(void* arg);

static void menu_nfc_magic_header_(const char* title)
{
    poom_arduboy_set_text_size(1);
    poom_arduboy_set_cursor(2, 2);
    (void)poom_arduboy_print(title);
    poom_arduboy_fill_rect(0, 0, ARDUBOY_WIDTH, HEADER_H, INVERT);
}

static void menu_nfc_magic_draw_busy_(const char* line)
{
    poom_arduboy_clear();
    menu_nfc_magic_header_("MAGIC CLONE");
    poom_arduboy_set_cursor(6, 26);
    (void)poom_arduboy_print(line ? line : "Working...");
    poom_arduboy_set_cursor(72, 56);
    (void)poom_arduboy_print(F("B:STOP"));
    poom_arduboy_display();
}

static void menu_nfc_magic_draw_idle_(void)
{
    poom_arduboy_clear();
    menu_nfc_magic_header_("MAGIC CLONE");
    poom_arduboy_set_cursor(6, 18);
    (void)poom_arduboy_print(F("Step 1: read the"));
    poom_arduboy_set_cursor(6, 28);
    (void)poom_arduboy_print(F("source card."));
    poom_arduboy_set_cursor(6, 42);
    (void)poom_arduboy_print(s_status);
    poom_arduboy_set_cursor(0, 56);
    (void)poom_arduboy_print(F("A:READ"));
    poom_arduboy_set_cursor(85, 56);
    (void)poom_arduboy_print(F("B:BACK"));
    poom_arduboy_display();
}

static void menu_nfc_magic_draw_src_done_(void)
{
    char line[22];
    poom_arduboy_clear();
    menu_nfc_magic_header_("MAGIC: SOURCE");

    (void)snprintf(line, sizeof(line), "%s", s_card_name[0] ? s_card_name : "CARD");
    poom_arduboy_set_cursor(6, 16);
    (void)poom_arduboy_print(line);

    (void)snprintf(line, sizeof(line), "Read %u/%u blk",
                   (unsigned)s_blocks_read, (unsigned)s_block_count);
    poom_arduboy_set_cursor(6, 28);
    (void)poom_arduboy_print(line);

    poom_arduboy_set_cursor(6, 40);
    (void)poom_arduboy_print(F("Present magic card"));

    poom_arduboy_set_cursor(0, 56);
    (void)poom_arduboy_print(F("A:WRITE"));
    poom_arduboy_set_cursor(60, 56);
    (void)poom_arduboy_print(F("U:REREAD"));
    poom_arduboy_set_cursor(110, 56);
    (void)poom_arduboy_print(F("B"));
    poom_arduboy_display();
}

static void menu_nfc_magic_draw_write_done_(void)
{
    char line[22];
    poom_arduboy_clear();
    menu_nfc_magic_header_("MAGIC: WRITE");

    poom_arduboy_set_cursor(6, 16);
    (void)poom_arduboy_print(s_status);

    (void)snprintf(line, sizeof(line), "Wrote %u/%u blk",
                   (unsigned)s_blocks_written, (unsigned)s_blocks_read);
    poom_arduboy_set_cursor(6, 28);
    (void)poom_arduboy_print(line);

    (void)snprintf(line, sizeof(line), "Verify B0: %s",
                   s_verify_ok ? "OK" : "--");
    poom_arduboy_set_cursor(6, 40);
    (void)poom_arduboy_print(line);

    poom_arduboy_set_cursor(0, 56);
    (void)poom_arduboy_print(F("A:AGAIN"));
    poom_arduboy_set_cursor(85, 56);
    (void)poom_arduboy_print(F("B:BACK"));
    poom_arduboy_display();
}

static void menu_nfc_magic_stop_rf_(void)
{
    if(s_rf_live)
    {
        poom_nfc_controller_stop();
        s_rf_live = false;
    }
}

/* Busy screen with a live progress bar (block read/write loops). */
static void menu_nfc_magic_draw_progress_(const char* label, uint16_t done,
                                          uint16_t total)
{
    char line[22];
    const int16_t x = 8;
    const int16_t y = 34;
    const int16_t w = ARDUBOY_WIDTH - 16;
    const int16_t h = 8;
    int16_t fill = 0;

    poom_arduboy_clear();
    menu_nfc_magic_header_("MAGIC CLONE");

    poom_arduboy_set_cursor(6, 20);
    (void)poom_arduboy_print(label ? label : "Working...");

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

static nfc_card_type_t menu_nfc_magic_detect_(const poom_nfc_dump_t* dump)
{
    if(dump == NULL || !poom_nfc_card_id_is_valid(&dump->id))
    {
        return NFC_CARD_UNKNOWN;
    }
    if(((dump->id.flags & POOM_NFC_CARD_FLAG_ATQA_SET) == 0U) ||
       ((dump->id.flags & POOM_NFC_CARD_FLAG_SAK_SET) == 0U))
    {
        return NFC_CARD_UNKNOWN;
    }
    const uint16_t atqa =
        (uint16_t)((uint16_t)dump->id.atqa[1] << 8) | (uint16_t)dump->id.atqa[0];
    return nfc_ident_detect_nfca(atqa, dump->id.sak);
}

static bool menu_nfc_magic_cancel_cb_(void* user_ctx)
{
    (void)user_ctx;
    return s_cancel_requested;
}

/* True if bytes 6..8 of a trailer are a valid MIFARE access-condition set
 * (each Cx nibble is the complement of its stored inverse). */
static bool menu_nfc_magic_access_valid_(const uint8_t t[16])
{
    const uint8_t nC1 = t[6] & 0x0FU;
    const uint8_t nC2 = (uint8_t)((t[6] >> 4) & 0x0FU);
    const uint8_t nC3 = t[7] & 0x0FU;
    const uint8_t C1 = (uint8_t)((t[7] >> 4) & 0x0FU);
    const uint8_t C2 = t[8] & 0x0FU;
    const uint8_t C3 = (uint8_t)((t[8] >> 4) & 0x0FU);
    return (C1 == (uint8_t)(nC1 ^ 0x0FU)) && (C2 == (uint8_t)(nC2 ^ 0x0FU)) &&
           (C3 == (uint8_t)(nC3 ^ 0x0FU));
}

/* Patch recovered keys into each sector trailer of the image and drop trailers
 * we can't safely clone. Recounts s_blocks_read afterwards. */
static void menu_nfc_magic_patch_trailers_(void)
{
    for(uint16_t b = 0U; b < s_block_count; b++)
    {
        /* A trailer is the last block of its sector. */
        const bool is_trailer =
            (b + 1U >= s_block_count) ||
            (poom_mifare_classic_sector_for_block((uint8_t)b) !=
             poom_mifare_classic_sector_for_block((uint8_t)(b + 1U)));
        if(!is_trailer || !s_block_ok[b])
        {
            continue;
        }

        const int sector = poom_mifare_classic_sector_for_block((uint8_t)b);
        uint8_t key_a[6];
        uint8_t key_b[6];
        const bool have_a =
            (sector >= 0) &&
            poom_mifare_classic_get_sector_key((uint8_t)sector,
                                               POOM_MIFARE_KEY_A, key_a);
        const bool have_b =
            (sector >= 0) &&
            poom_mifare_classic_get_sector_key((uint8_t)sector,
                                               POOM_MIFARE_KEY_B, key_b);

        if(!have_a || !menu_nfc_magic_access_valid_(s_image[b]))
        {
            /* Can't rebuild a safe trailer: skip it rather than brick a sector. */
            s_block_ok[b] = false;
            continue;
        }
        (void)memcpy(&s_image[b][0], key_a, 6);
        if(have_b)
        {
            (void)memcpy(&s_image[b][10], key_b, 6);
        }
    }

    s_blocks_read = 0U;
    for(uint16_t b = 0U; b < s_block_count; b++)
    {
        if(s_block_ok[b])
        {
            s_blocks_read++;
        }
    }
}

/* Step 1: recover keys and read the whole source card into s_image. */
static void menu_nfc_magic_read_source_(void)
{
    poom_nfc_dump_t dump;
    poom_nfc_dict_attack_result_t res;

    s_blocks_read = 0U;
    s_block_count = 0U;
    s_card_name[0] = '\0';
    (void)memset(s_block_ok, 0, sizeof(s_block_ok));

    menu_nfc_magic_draw_busy_("Scanning source...");

    if(!poom_nfc_controller_start())
    {
        (void)snprintf(s_status, sizeof(s_status), "RF START FAIL");
        return;
    }
    s_rf_live = true;

    if(!poom_nfc_controller_capture_probe(MENU_NFC_MAGIC_SCAN_MS, &dump) ||
       !poom_nfc_card_id_is_valid(&dump.id))
    {
        (void)snprintf(s_status, sizeof(s_status), "NO CARD");
        menu_nfc_magic_stop_rf_();
        return;
    }

    const nfc_card_type_t type = menu_nfc_magic_detect_(&dump);
    if(!poom_mifare_classic_is_supported_card(type))
    {
        (void)snprintf(s_status, sizeof(s_status), "NOT MFC");
        menu_nfc_magic_stop_rf_();
        return;
    }
    (void)snprintf(s_card_name, sizeof(s_card_name), "%s",
                   nfc_ident_card_type_to_str(type));

    if(!poom_nfc_controller_connect() ||
       !poom_mifare_classic_bind_card(dump.id.uid, dump.id.uid_len, type))
    {
        (void)snprintf(s_status, sizeof(s_status), "BIND FAIL");
        menu_nfc_magic_stop_rf_();
        return;
    }

    if(poom_nfc_dict_count(poom_nfc_dict_active()) == 0U)
    {
        (void)poom_nfc_dict_load_file(MENU_NFC_MAGIC_SD_DICT_FILE,
                                      poom_nfc_dict_active());
    }

    menu_nfc_magic_draw_busy_("Recovering keys...");
    s_cancel_requested = false;
    (void)poom_nfc_dict_attack_run_ex(poom_nfc_dict_active(), true, true,
                                      menu_nfc_magic_cancel_cb_, NULL, NULL,
                                      &res);
    if(s_cancel_requested)
    {
        (void)snprintf(s_status, sizeof(s_status), "STOPPED");
        menu_nfc_magic_stop_rf_();
        return;
    }

    menu_nfc_magic_draw_busy_("Reading blocks...");
    uint16_t maxb = poom_mifare_classic_get_block_count();
    if(maxb > MENU_NFC_MAGIC_MAX_BLOCKS)
    {
        maxb = MENU_NFC_MAGIC_MAX_BLOCKS;
    }
    s_block_count = maxb;
    for(uint16_t b = 0U; b < maxb; b++)
    {
        if(s_cancel_requested)
        {
            break;
        }
        uint8_t buf[16];
        if(poom_mifare_classic_read_block((uint8_t)b, buf))
        {
            (void)memcpy(s_image[b], buf, 16);
            s_block_ok[b] = true;
            s_blocks_read++;
        }
        if((b % 4U) == 0U)
        {
            menu_nfc_magic_draw_progress_("Reading blocks...",
                                          (uint16_t)(b + 1U), maxb);
        }
    }

    /* Sector-trailer blocks read back with Key A (and usually Key B) masked to
     * zero, because keys are not readable. Patch the recovered keys back in so
     * the clone carries the real keys rather than 000000000000. Access bytes
     * (6..9) are readable, so keep them, but only if they are a valid MIFARE
     * access-condition set; skip a trailer whose Key A is unknown or whose
     * access bits are malformed rather than risk bricking the clone. */
    menu_nfc_magic_patch_trailers_();

    menu_nfc_magic_stop_rf_();

    if(s_blocks_read == 0U)
    {
        (void)snprintf(s_status, sizeof(s_status), "READ FAIL");
    }
    else if(s_blocks_read == s_block_count)
    {
        (void)snprintf(s_status, sizeof(s_status), "FULL READ");
    }
    else
    {
        (void)snprintf(s_status, sizeof(s_status), "PARTIAL READ");
    }
}

/* Step 2: open a gen1a magic card and write every block we hold. */
static void menu_nfc_magic_write_target_(void)
{
    poom_nfc_dump_t dump;

    s_blocks_written = 0U;
    s_verify_ok = false;

    if(s_blocks_read == 0U)
    {
        (void)snprintf(s_status, sizeof(s_status), "READ A CARD FIRST");
        return;
    }

    menu_nfc_magic_draw_busy_("Scanning magic...");

    if(!poom_nfc_controller_start())
    {
        (void)snprintf(s_status, sizeof(s_status), "RF START FAIL");
        return;
    }
    s_rf_live = true;

    if(!poom_nfc_controller_capture_probe(MENU_NFC_MAGIC_SCAN_MS, &dump) ||
       !poom_nfc_card_id_is_valid(&dump.id))
    {
        (void)snprintf(s_status, sizeof(s_status), "NO CARD");
        menu_nfc_magic_stop_rf_();
        return;
    }

    menu_nfc_magic_draw_busy_("Gen1a unlock...");
    if(!poom_nfc_magic_gen1a_unlock())
    {
        (void)snprintf(s_status, sizeof(s_status), "NOT A GEN1A CARD");
        menu_nfc_magic_stop_rf_();
        return;
    }

    menu_nfc_magic_draw_busy_("Writing magic...");
    s_cancel_requested = false;
    for(uint16_t b = 0U; b < s_block_count; b++)
    {
        if(s_cancel_requested)
        {
            break;
        }
        if(!s_block_ok[b])
        {
            continue;
        }
        /* Block 0 holds UID+BCC+SAK+ATQA. Only clone it when it's a valid
         * 4-byte-UID manufacturer block (BCC = UID0^UID1^UID2^UID3); a 7-byte
         * UID source or a garbled read would write a bad BCC and can make a
         * gen1a card unreadable, so skip it in that case. */
        if(b == 0U)
        {
            const uint8_t bcc = (uint8_t)(s_image[0][0] ^ s_image[0][1] ^
                                          s_image[0][2] ^ s_image[0][3]);
            if(s_image[0][4] != bcc)
            {
                continue;
            }
        }
        if(poom_nfc_magic_gen1a_write_block((uint8_t)b, s_image[b]))
        {
            s_blocks_written++;
        }
        if((b % 4U) == 0U)
        {
            menu_nfc_magic_draw_progress_("Writing magic...",
                                          (uint16_t)(b + 1U), s_block_count);
        }
    }

    /* Verify block 0 (the UID block) read back matches what we wrote. */
    if(s_block_ok[0])
    {
        uint8_t rb[16];
        if(poom_nfc_magic_gen1a_read_block(0U, rb) &&
           (memcmp(rb, s_image[0], 16) == 0))
        {
            s_verify_ok = true;
        }
    }

    menu_nfc_magic_stop_rf_();

    if(s_blocks_written == 0U)
    {
        (void)snprintf(s_status, sizeof(s_status), "WRITE FAIL");
    }
    else if(s_blocks_written == s_blocks_read)
    {
        (void)snprintf(s_status, sizeof(s_status), "CLONE DONE");
    }
    else
    {
        (void)snprintf(s_status, sizeof(s_status), "PARTIAL CLONE");
    }
}

/* Run a long op with the busy flag set, then drain any buttons queued while it
 * ran so they don't replay as menu presses afterward. */
static void menu_nfc_magic_do_read_(void)
{
    s_busy = true;
    menu_nfc_magic_read_source_();
    s_busy = false;
    if(s_btn_q != NULL)
    {
        (void)xQueueReset(s_btn_q);
    }
}

static void menu_nfc_magic_do_write_(void)
{
    s_busy = true;
    menu_nfc_magic_write_target_();
    s_busy = false;
    if(s_btn_q != NULL)
    {
        (void)xQueueReset(s_btn_q);
    }
}

static void menu_nfc_magic_button_cb_(const poom_sbus_msg_t* msg, void* user_ctx)
{
    (void)user_ctx;
    if(!s_active || msg == NULL || msg->len < sizeof(button_event_msg_t) ||
       s_btn_q == NULL)
    {
        return;
    }
    button_event_msg_t ev;
    memcpy(&ev, msg->data, sizeof(ev));

    /* While a long read/write runs, a B press cancels it cooperatively and is
     * consumed here so it is not also queued (which would otherwise replay as
     * an exit / next-step press once the op finishes). */
    if(s_busy && ev.event == BUTTON_SINGLE_CLICK && ev.button == BTN_B)
    {
        s_cancel_requested = true;
        return;
    }

    menu_nfc_magic_button_msg_t qmsg = {.button = ev.button, .event = ev.event};
    (void)xQueueSend(s_btn_q, &qmsg, 0);
}

static void menu_nfc_magic_exit_(void)
{
    TaskHandle_t current_task = xTaskGetCurrentTaskHandle();

    menu_nfc_magic_stop_rf_();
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

    /* Unsubscribe BEFORE freeing the queue (no in-flight cb to a freed queue). */
    if(s_buttons_subscribed)
    {
        (void)poom_sbus_unsubscribe_cb("input/button",
                                       menu_nfc_magic_button_cb_, s_sbus_user);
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

static void menu_nfc_magic_ui_task_(void* arg)
{
    (void)arg;

    s_state = MAGIC_STATE_IDLE;
    menu_nfc_magic_draw_idle_();

    while(s_active && !s_exit_requested)
    {
        menu_nfc_magic_button_msg_t msg;
        if(s_btn_q == NULL ||
           xQueueReceive(s_btn_q, &msg,
                         pdMS_TO_TICKS(MENU_NFC_MAGIC_REFRESH_MS)) != pdTRUE)
        {
            continue;
        }
        if(msg.event != BUTTON_SINGLE_CLICK)
        {
            continue;
        }

        if(s_state == MAGIC_STATE_IDLE)
        {
            if(msg.button == BTN_A)
            {
                menu_nfc_magic_do_read_();
                s_state = (s_blocks_read > 0U) ? MAGIC_STATE_SRC_DONE
                                               : MAGIC_STATE_IDLE;
                if(s_state == MAGIC_STATE_SRC_DONE)
                {
                    menu_nfc_magic_draw_src_done_();
                }
                else
                {
                    menu_nfc_magic_draw_idle_();
                }
            }
            else if(msg.button == BTN_B)
            {
                s_exit_requested = true;
            }
        }
        else if(s_state == MAGIC_STATE_SRC_DONE)
        {
            if(msg.button == BTN_A)
            {
                menu_nfc_magic_do_write_();
                s_state = MAGIC_STATE_WRITE_DONE;
                menu_nfc_magic_draw_write_done_();
            }
            else if(msg.button == BTN_UP)
            {
                menu_nfc_magic_do_read_();
                s_state = (s_blocks_read > 0U) ? MAGIC_STATE_SRC_DONE
                                               : MAGIC_STATE_IDLE;
                if(s_state == MAGIC_STATE_SRC_DONE)
                {
                    menu_nfc_magic_draw_src_done_();
                }
                else
                {
                    menu_nfc_magic_draw_idle_();
                }
            }
            else if(msg.button == BTN_B)
            {
                s_exit_requested = true;
            }
        }
        else /* MAGIC_STATE_WRITE_DONE */
        {
            if(msg.button == BTN_A)
            {
                menu_nfc_magic_do_write_();
                menu_nfc_magic_draw_write_done_();
            }
            else if(msg.button == BTN_B)
            {
                s_exit_requested = true;
            }
        }
    }

    menu_nfc_magic_exit_();
    vTaskDelete(NULL);
}

void menu_nfc_magic_show(void)
{
    s_active = true;
    s_exit_requested = false;
    s_rf_live = false;
    s_state = MAGIC_STATE_IDLE;
    s_blocks_read = 0U;
    s_blocks_written = 0U;
    s_block_count = 0U;
    s_verify_ok = false;
    (void)snprintf(s_status, sizeof(s_status), "READY");

    if(!s_buttons_subscribed)
    {
        if(poom_sbus_subscribe_cb("input/button", menu_nfc_magic_button_cb_,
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
        s_btn_q = xQueueCreate(8, sizeof(menu_nfc_magic_button_msg_t));
        if(s_btn_q == NULL)
        {
            s_active = false;
            if(s_buttons_subscribed)
            {
                (void)poom_sbus_unsubscribe_cb(
                    "input/button", menu_nfc_magic_button_cb_, s_sbus_user);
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
        if(xTaskCreate(menu_nfc_magic_ui_task_, "menu_nfc_magic",
                       MENU_NFC_MAGIC_STACK, NULL, MENU_NFC_MAGIC_PRIO,
                       &s_ui_task) != pdPASS)
        {
            s_ui_task = NULL;
            s_active = false;
            if(s_buttons_subscribed)
            {
                (void)poom_sbus_unsubscribe_cb(
                    "input/button", menu_nfc_magic_button_cb_, s_sbus_user);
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
