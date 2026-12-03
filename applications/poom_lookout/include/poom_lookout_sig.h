// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM
//
// LOOKOUT passive signature classifier (pure C, no ESP-IDF dependencies so it
// can be unit-tested on the host).
//
// The matching rules are a C port of the MIT-licensed detection logic in
// valleytechsolutions/Dragon-Detector (firmware/include/detection.h, axon.h,
// vendor_prefixes.h at commit b80165509e2d4b89e09aa2738bf224e118e80819,
// Copyright (c) 2026 Valleytech Custom Solutions), which is the authoritative
// source. The MIT-era Recon classifier of valleytechsolutions/Quartermaster
// 1.2.1 (commit 531be55, Copyright (c) 2026 Valleytech Solutions) has the same
// vendor prefixes and named signatures but differs in a few address and
// malformed-payload rules. Both were MIT licensed at those commits; no later
// GPL code is used. Public identifier facts were cross-checked against
// Colonel Panic's MIT-licensed AXEOFF / Flock-You / OUI-SPY Unified Blue;
// none of their code is included. See docs/LOOKOUT.md.
//
// A match is broadcast evidence only. It never proves that a device is
// recording, who owns it, or what it is used for.

#ifndef POOM_LOOKOUT_SIG_H
#define POOM_LOOKOUT_SIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Device categories, in on-screen sort priority groups. */
typedef enum
{
    LK_CAT_FLOCK = 0,  /* Flock Safety cameras / accessories / batteries */
    LK_CAT_ALPR,       /* other ALPR vendors (Genetec, Motorola Solutions) */
    LK_CAT_RAVEN,      /* acoustic gunshot sensors (Raven, ShotSpotter) */
    LK_CAT_AXON,       /* Axon / WatchGuard / Digital Ally body cameras */
    LK_CAT_RING,       /* Ring doorbells and cameras */
    LK_CAT_CAMERA,     /* other camera vendors (Hikvision, Wyze, Verkada...) */
    LK_CAT_GLASSES,    /* Meta Ray-Ban / Oakley, Snap Spectacles, Vuzix */
    LK_CAT_DRONE,      /* Remote ID broadcasts and drone vendors */
    LK_CAT_AIRTAG,     /* Apple Find My / DULT trackers */
    LK_CAT_SMARTTAG,   /* Samsung Galaxy SmartTag */
    LK_CAT_TILE,       /* Tile trackers */
    LK_CAT_GOOGLE,     /* Google Find Hub / Chipolo tags */
    LK_CAT_FLIPPER,    /* Flipper Zero */
    LK_CAT_HACKTOOL,   /* Pineapple, Pwnagotchi, Biscuit, Nyanbox, HaleHound */
    LK_CAT_SKIMMER,    /* HC-05/HC-06 style serial modules */
    LK_CAT_IBEACON,    /* iBeacon proximity beacons */
    LK_CAT_WATCH,      /* user watch list loaded from the SD card */
    LK_CAT_COUNT,
    LK_CAT_NONE = 0xFF,
} lk_category_t;

#define LK_CAT_MASK_ALL ((uint32_t)((1UL << LK_CAT_COUNT) - 1UL))

typedef enum
{
    LK_CONF_NONE = 0,
    LK_CONF_WEAK,
    LK_CONF_MEDIUM,
    LK_CONF_STRONG,
} lk_confidence_t;

typedef struct
{
    uint8_t category;    /* lk_category_t, LK_CAT_NONE when unclassified */
    uint8_t confidence;  /* lk_confidence_t */
    const char *evidence;/* static (or watch-list owned) text; never NULL */
} lk_match_t;

#define LK_NAME_LEN  (41U)  /* 40 characters: a 32-byte SSID or a 40-digit Remote ID */
#define LK_ID_LEN    (41U)  /* Remote ID basic ID: 20 characters, or 20 bytes as hex */

typedef struct
{
    lk_match_t match;
    bool payload_valid;          /* advertisement / frame body parsed cleanly */
    bool remote_id;              /* decoded ASTM F3411 Remote ID */
    uint8_t channel;             /* Wi-Fi DS channel IE, 0 if absent */
    char name[LK_NAME_LEN];      /* BLE name or beacon SSID (printable) */
    char drone_id[LK_ID_LEN];    /* first Remote ID basic ID, if decoded (types 3 and 4 in hex) */
} lk_result_t;

/* ---- Category metadata ------------------------------------------------- */
const char *lk_category_label(uint8_t category);   /* short UI label, <= 10 chars */
const char *lk_category_title(uint8_t category);   /* longer description */
const char *lk_category_key(uint8_t category);     /* SD/NVS key, e.g. "FLOCK" */
uint8_t lk_category_priority(uint8_t category);    /* higher sorts first */
bool lk_category_parse(const char *key, uint8_t *out_category);
const char *lk_confidence_name(uint8_t confidence);/* "strong" / "medium" / "weak" */

/* ---- Classifiers ------------------------------------------------------- */
/**
 * Classify one BLE advertisement. adv/rsp are the advertising and scan
 * response payloads (either may be empty). addr_type follows the HCI
 * convention: 0 public, 1 random, 2 public identity, 3 random identity.
 * Returns true when the result carries a category.
 */
bool lk_classify_ble(const uint8_t *adv, size_t adv_len,
                     const uint8_t *rsp, size_t rsp_len,
                     const uint8_t mac[6], uint8_t addr_type,
                     lk_result_t *out);

/**
 * Classify one raw 802.11 management or data frame WITHOUT the 4-byte FCS.
 * The transmitter is frame[10..15]. Returns true when classified.
 */
bool lk_classify_wifi(const uint8_t *frame, size_t len, lk_result_t *out);

/** Address-only evidence (vendor table, research prefixes). The evidence of a
 *  vendor-table match is that row's text, which names the registered vendor. */
lk_match_t lk_address_hint(const uint8_t mac[6], bool public_address, lk_match_t current);

/* ---- SD-card watch list ------------------------------------------------ */
typedef enum
{
    LK_RULE_OUI = 0,   /* 3-byte prefix, any address type */
    LK_RULE_MAC,       /* exact 6-byte address */
    LK_RULE_NAME,      /* case-insensitive substring of a BLE name */
    LK_RULE_SSID,      /* case-insensitive substring of a beacon SSID */
    LK_RULE_COMPANY,   /* BLE manufacturer company ID */
    LK_RULE_UUID16,    /* BLE 16-bit service UUID (list or service data) */
} lk_rule_kind_t;

#define LK_RULE_TEXT_LEN  (24U)
#define LK_RULE_LABEL_LEN (24U)
#define LK_RULES_MAX      (64U)
#define LK_RULE_LINE_MAX  (127U)  /* characters per targets.csv line, line ending excluded */

typedef struct
{
    uint8_t kind;      /* lk_rule_kind_t */
    uint8_t category;  /* lk_category_t */
    uint8_t mac[6];
    uint16_t id;
    char text[LK_RULE_TEXT_LEN];
    char label[LK_RULE_LABEL_LEN];  /* shown as evidence */
} lk_rule_t;

/**
 * Parse one watch-list line: kind,value,category[,label]
 * Returns 1 for a rule, 0 for a blank/comment/header line, -1 on error.
 */
int lk_rule_parse_line(const char *line, lk_rule_t *out);

/** Install a watch list. The array must stay valid until replaced (NULL, 0 clears). */
void lk_rules_set(const lk_rule_t *rules, size_t count);

#ifdef __cplusplus
}
#endif

#endif /* POOM_LOOKOUT_SIG_H */
