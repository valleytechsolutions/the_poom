// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM
//
// LOOKOUT passive signature classifier. C port of the MIT-licensed rules in
// valleytechsolutions/Dragon-Detector @ b80165509e2d (detection.h, axon.h,
// vendor_prefixes.h). Quartermaster 1.2.1 Recon (MIT, @ 531be55) has the same
// vendor table and rule families. Original rules Copyright (c) 2026 Valleytech
// Custom Solutions (Dragon Detector) and Valleytech Solutions (Quartermaster),
// MIT License. The Wi-Fi peer-name parser is adapted, through Dragon Detector,
// from ESP32 Marauder (MIT, Copyright (c) 2020 Just Call Me Koko). See
// docs/LOOKOUT.md for the full notices and provenance.
//
// Every parser is bounded: it never reads outside the supplied buffers. A
// malformed field marks the payload invalid and supplies no identifiers;
// identifiers from well-formed fields before it are kept, as in the reference.

#include "poom_lookout_sig.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "lookout_vendor_table.inc"

#define LK_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* ======================================================================== */
/* Category metadata                                                        */
/* ======================================================================== */

typedef struct
{
    const char *key;
    const char *label;
    const char *title;
    uint8_t priority;
} lk_category_info_t;

static const lk_category_info_t s_categories[LK_CAT_COUNT] = {
    [LK_CAT_FLOCK]    = {"FLOCK",    "FLOCK",      "Flock Safety camera/accessory", 100},
    [LK_CAT_ALPR]     = {"ALPR",     "ALPR",       "ALPR vendor (Genetec/Motorola)", 100},
    [LK_CAT_RAVEN]    = {"RAVEN",    "RAVEN",      "Acoustic gunshot sensor",        50},
    [LK_CAT_AXON]     = {"AXON",     "AXON BWC",   "Axon/TASER body-camera family",  95},
    [LK_CAT_RING]     = {"RING",     "RING",       "Ring doorbell/camera vendor",    90},
    [LK_CAT_CAMERA]   = {"CAMERA",   "CAMERA",     "Security camera vendor",         90},
    [LK_CAT_GLASSES]  = {"GLASSES",  "CAM GLASS",  "Camera glasses (Meta/Snap)",     90},
    [LK_CAT_DRONE]    = {"DRONE",    "DRONE",      "Drone / Remote ID",              85},
    [LK_CAT_AIRTAG]   = {"AIRTAG",   "AIRTAG",     "Apple Find My / DULT tracker",   10},
    [LK_CAT_SMARTTAG] = {"SMARTTAG", "SMARTTAG",   "Samsung Galaxy SmartTag",        10},
    [LK_CAT_TILE]     = {"TILE",     "TILE",       "Tile tracker",                   10},
    [LK_CAT_GOOGLE]   = {"GOOGLE",   "GOOGLE TAG", "Google Find Hub / Chipolo tag",  10},
    [LK_CAT_FLIPPER]  = {"FLIPPER",  "FLIPPER",    "Flipper Zero",                   75},
    [LK_CAT_HACKTOOL] = {"HACKTOOL", "HACK TOOL",  "Pentest tool (Pineapple etc.)",  50},
    [LK_CAT_SKIMMER]  = {"SKIMMER",  "SKIMMER",    "Serial BT module (skimmer-like)",50},
    [LK_CAT_IBEACON]  = {"IBEACON",  "IBEACON",    "iBeacon proximity beacon",        5},
    [LK_CAT_WATCH]    = {"WATCH",    "WATCHLIST",  "SD-card watch list match",       99},
};

const char *lk_category_label(uint8_t category)
{
    return category < LK_CAT_COUNT ? s_categories[category].label : "UNKNOWN";
}

const char *lk_category_title(uint8_t category)
{
    return category < LK_CAT_COUNT ? s_categories[category].title : "Unclassified";
}

const char *lk_category_key(uint8_t category)
{
    return category < LK_CAT_COUNT ? s_categories[category].key : "NONE";
}

uint8_t lk_category_priority(uint8_t category)
{
    return category < LK_CAT_COUNT ? s_categories[category].priority : 0U;
}

static bool lk_iequal_(const char *a, const char *b)
{
    while(*a != '\0' && *b != '\0')
    {
        if(tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

bool lk_category_parse(const char *key, uint8_t *out_category)
{
    if(key == NULL || out_category == NULL) return false;
    for(uint8_t i = 0; i < LK_CAT_COUNT; ++i)
    {
        if(lk_iequal_(key, s_categories[i].key))
        {
            *out_category = i;
            return true;
        }
    }
    return false;
}

const char *lk_confidence_name(uint8_t confidence)
{
    switch(confidence)
    {
        case LK_CONF_STRONG: return "strong";
        case LK_CONF_MEDIUM: return "medium";
        case LK_CONF_WEAK:   return "weak";
        default:             return "none";
    }
}

/* ======================================================================== */
/* Small helpers (mirroring the reference helpers)                          */
/* ======================================================================== */

static const lk_match_t LK_NO_MATCH = {LK_CAT_NONE, LK_CONF_NONE, "no specific signature"};

static lk_match_t lk_m_(uint8_t category, uint8_t confidence, const char *evidence)
{
    lk_match_t m = {category, confidence, evidence};
    return m;
}

/* Case-insensitive substring. */
static bool lk_contains_(const char *haystack, const char *needle)
{
    if(*needle == '\0') return true;
    for(; *haystack != '\0'; ++haystack)
    {
        size_t i = 0;
        while(needle[i] != '\0' && haystack[i] != '\0' &&
              tolower((unsigned char)haystack[i]) == tolower((unsigned char)needle[i]))
        {
            ++i;
        }
        if(needle[i] == '\0') return true;
    }
    return false;
}

static bool lk_bytes_contain_(const uint8_t *p, size_t n, const char *s)
{
    const size_t l = strlen(s);
    if(l == 0U || l > n) return false;
    for(size_t i = 0; i + l <= n; ++i)
    {
        if(memcmp(p + i, s, l) == 0) return true;
    }
    return false;
}

static void lk_safe_text_(char *out, size_t cap, const uint8_t *in, size_t n)
{
    size_t i = 0;
    if(cap == 0U) return;
    for(; i < n && i < cap - 1U; ++i)
    {
        out[i] = (in[i] >= 32U && in[i] < 127U) ? (char)in[i] : '?';
    }
    out[i] = '\0';
}

static bool lk_equal_name_(const char *a, const char *b)
{
    return strlen(a) == strlen(b) && lk_contains_(a, b);
}

/* Case-insensitive prefix followed by end, space, '-' or '_'. */
static bool lk_named_prefix_(const char *s, const char *prefix)
{
    const size_t n = strlen(prefix);
    if(strlen(s) < n) return false;
    for(size_t i = 0; i < n; ++i)
    {
        if(tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i])) return false;
    }
    return s[n] == '\0' || s[n] == ' ' || s[n] == '-' || s[n] == '_';
}

static uint32_t lk_prefix24_(const uint8_t *m)
{
    return ((uint32_t)m[0] << 16) | ((uint32_t)m[1] << 8) | (uint32_t)m[2];
}

/* ======================================================================== */
/* Address evidence                                                         */
/* ======================================================================== */

/* Flock research OUIs (Flock Noir 0559417 / Flock-You research, via the
 * reference detection.h). Shared chip vendors: weak evidence only. */
static const uint32_t s_flock_ouis[] = {
    0x70c94e, 0x3c9180, 0xd8f3bc, 0x803049, 0xb83532, 0x145afc, 0x744ca1, 0x083a88,
    0x9c2f9d, 0xc03532, 0x940853, 0xe4aaea, 0xf46add, 0xe00af6, 0x24b2b9, 0x00f48d,
    0xd03957, 0xe8d0fc, 0xe04f43, 0xb81ea4, 0x700894, 0x588e81, 0xec1bbd, 0x5800e3,
    0x9035ea, 0x5c93a2, 0x646e69, 0x14b5cd, 0xb41e52, 0x00037f,
};

static bool lk_flock_prefix_(const uint8_t *m)
{
    if((m[0] & 3U) != 0U) return false;
    const uint32_t p = lk_prefix24_(m);
    for(size_t i = 0; i < LK_ARRAY_LEN(s_flock_ouis); ++i)
    {
        if(s_flock_ouis[i] == p) return true;
    }
    return false;
}

static const lk_vendor_prefix_t *lk_vendor_lookup_(const uint8_t *mac)
{
    const uint32_t prefix = lk_prefix24_(mac);
    size_t lo = 0, hi = LK_ARRAY_LEN(s_lk_vendor_prefixes);
    while(lo < hi)
    {
        const size_t mid = lo + (hi - lo) / 2U;
        if(lk_prefix24_(s_lk_vendor_prefixes[mid].prefix) < prefix) lo = mid + 1U;
        else hi = mid;
    }
    if(lo < LK_ARRAY_LEN(s_lk_vendor_prefixes) &&
       lk_prefix24_(s_lk_vendor_prefixes[lo].prefix) == prefix)
    {
        return &s_lk_vendor_prefixes[lo];
    }
    return NULL;
}

lk_match_t lk_address_hint(const uint8_t mac[6], bool public_address, lk_match_t current)
{
    if(mac == NULL || !public_address || (mac[0] & 1U) != 0U || current.confidence >= LK_CONF_MEDIUM)
        return current;
    const uint32_t prefix = lk_prefix24_(mac);
    /* Literal, spoofable local-address patterns, never vendor assignments. */
    if(current.confidence == LK_CONF_NONE)
    {
        if(prefix == 0x826bf2U)
            return lk_m_(LK_CAT_FLOCK, LK_CONF_WEAK, "Local address research pattern; no vendor or camera identity");
        if(prefix == 0x02c0caU || prefix == 0x021337U)
            return lk_m_(LK_CAT_HACKTOOL, LK_CONF_WEAK, "Local pentest address pattern; easily changed or spoofed");
    }
    if((mac[0] & 2U) != 0U) return current;
    const lk_vendor_prefix_t *v = lk_vendor_lookup_(mac);
    if(v != NULL && v->confidence > current.confidence)
    {
        return lk_m_(v->category, v->confidence, s_lk_vendor_evidence[v->evidence]);
    }
    if(current.confidence != LK_CONF_NONE) return current;
    if(lk_flock_prefix_(mac))
        return lk_m_(LK_CAT_FLOCK, LK_CONF_WEAK, "Flock research OUI; shared chip vendor possible");
    return current;
}

/* ======================================================================== */
/* Name evidence (reference named())                                        */
/* ======================================================================== */

static lk_match_t lk_named_(const char *name, bool ble)
{
    if(lk_equal_name_(name, "flock noir") || lk_named_prefix_(name, "dragon detector"))
        return lk_m_(LK_CAT_NONE, LK_CONF_NONE, "detector dashboard, not a camera");
    if(ble)
    {
        const size_t len = strlen(name);
        bool serial = len == 10U;
        for(size_t i = 0; serial && i < 10U; ++i) serial = isdigit((unsigned char)name[i]) != 0;
        bool fs = len >= 7U && len <= 15U && strncmp(name, "FS-", 3) == 0;
        for(size_t i = 3; fs && name[i] != '\0'; ++i) fs = isxdigit((unsigned char)name[i]) != 0;
        if(fs || serial || lk_equal_name_(name, "FS Ext Battery") || lk_contains_(name, "flock") ||
           lk_contains_(name, "penguin") || lk_contains_(name, "pigvision"))
            return lk_m_(LK_CAT_FLOCK, LK_CONF_WEAK, "Flock/battery name match; names are spoofable");
        if(lk_contains_(name, "axon") || lk_contains_(name, "bodyworn"))
            return lk_m_(LK_CAT_AXON, LK_CONF_WEAK, "Axon name match; names are spoofable");
        if(lk_contains_(name, "flipper"))
            return lk_m_(LK_CAT_FLIPPER, LK_CONF_WEAK, "Flipper name match; names are spoofable");
    }
    if(lk_named_prefix_(name, "biscuit"))
        return lk_m_(LK_CAT_HACKTOOL, LK_CONF_WEAK, "Biscuit name; Pro/Ultra model unverified");
    if(lk_named_prefix_(name, "flipper"))
        return lk_m_(LK_CAT_FLIPPER, LK_CONF_WEAK, "Flipper name only; spoofable");
    if(lk_contains_(name, "smarttag"))
        return lk_m_(LK_CAT_SMARTTAG, LK_CONF_WEAK, "SmartTag advertised name only");
    if(lk_contains_(name, "airtag"))
        return lk_m_(LK_CAT_AIRTAG, LK_CONF_WEAK, "AirTag advertised name only");
    if(lk_contains_(name, "pwnagotchi"))
        return lk_m_(LK_CAT_HACKTOOL, LK_CONF_WEAK, "Pwnagotchi name; spoofable");
    if(lk_contains_(name, "pineapple") || lk_contains_(name, "hak5"))
        return lk_m_(LK_CAT_HACKTOOL, LK_CONF_WEAK, "Pineapple/Hak5 name; model unverified");
    if(lk_contains_(name, "nyanbox"))
        return lk_m_(LK_CAT_HACKTOOL, LK_CONF_WEAK, "Nyanbox advertised name only");
    if(lk_contains_(name, "halehound"))
        return lk_m_(LK_CAT_HACKTOOL, LK_CONF_WEAK, "HaleHound advertised name only");
    if(lk_contains_(name, "ray-ban") || lk_contains_(name, "rayban") || lk_contains_(name, "oakley meta") ||
       lk_named_prefix_(name, "spectacles"))
        return lk_m_(LK_CAT_GLASSES, LK_CONF_WEAK, "Advertised camera-glasses name");
    if(lk_named_prefix_(name, "axon") || lk_named_prefix_(name, "AB2") || lk_named_prefix_(name, "AB3") ||
       lk_named_prefix_(name, "AB4"))
        return lk_m_(LK_CAT_AXON, LK_CONF_WEAK, "Body-camera-like advertised name");
    if(lk_named_prefix_(name, "flock"))
        return lk_m_(LK_CAT_FLOCK, LK_CONF_WEAK, "Advertised Flock name");
    if(lk_named_prefix_(name, "ring"))
        return lk_m_(LK_CAT_RING, LK_CONF_WEAK, "Ring-like name; spoofable");
    if(lk_named_prefix_(name, "raven"))
        return lk_m_(LK_CAT_RAVEN, LK_CONF_WEAK, "Raven name; service not observed");
    if(lk_named_prefix_(name, "penguin") || lk_named_prefix_(name, "pigvision"))
        return lk_m_(LK_CAT_FLOCK, LK_CONF_WEAK, "Flock research name; camera unverified");
    if(strlen(name) >= 5U && tolower((unsigned char)name[0]) == 'p' && tolower((unsigned char)name[1]) == 'w' &&
       tolower((unsigned char)name[2]) == 'n' && tolower((unsigned char)name[3]) == 'e' &&
       tolower((unsigned char)name[4]) == 'd')
        return lk_m_(LK_CAT_HACKTOOL, LK_CONF_WEAK, "pwned SSID/name prefix; hardware unverified");
    if(lk_named_prefix_(name, "deauther"))
        return lk_m_(LK_CAT_HACKTOOL, LK_CONF_WEAK, "Deauther-style name; hardware unverified");
    if(lk_named_prefix_(name, "HC-03") || lk_named_prefix_(name, "HC-05") || lk_named_prefix_(name, "HC-06") ||
       lk_named_prefix_(name, "HC-08") || lk_named_prefix_(name, "RN42") || lk_named_prefix_(name, "BT04-A"))
        return lk_m_(LK_CAT_SKIMMER, LK_CONF_WEAK, "Generic serial module; skimming not established");
    return LK_NO_MATCH;
}

/* ======================================================================== */
/* Remote ID (ASTM F3411) structural decode                                 */
/* ======================================================================== */

/* Written for POOM from the public ASTM F3411 wire layout. It only checks the
 * message structure and reads the Basic ID; no OpenDroneID library code is
 * included (Dragon Detector links that Apache-2.0 decoder, LOOKOUT does not). */

/* Validates one 25-byte message. The first Basic ID is written to id
 * (LK_ID_LEN bytes) while id is still empty. */
static bool lk_odid_message_(const uint8_t *msg, char id[LK_ID_LEN])
{
    const uint8_t kind = (uint8_t)(msg[0] >> 4);
    if(kind == 0U)
    {
        const uint8_t id_type = (uint8_t)(msg[1] >> 4);
        if(id_type != 0U && id[0] == '\0')
        {
            if(id_type == 3U || id_type == 4U)
            {
                /* UTM UUID / session ID are binary: all 20 bytes in hex. */
                static const char hex[] = "0123456789ABCDEF";
                size_t o = 0;
                for(size_t k = 0; k < 20U; ++k)
                {
                    id[o++] = hex[msg[2 + k] >> 4];
                    id[o++] = hex[msg[2 + k] & 15U];
                }
                id[o] = '\0';
            }
            else
            {
                size_t k = 0;
                while(k < 20U && msg[2 + k] != 0U) ++k;
                lk_safe_text_(id, LK_ID_LEN, msg + 2, k);
            }
        }
        return true;
    }
    if(kind == 2U)
    {
        /* Authentication page zero carries the length fields. */
        if((msg[1] & 15U) == 0U && (msg[2] >= 16U || 17U + (unsigned)msg[2] * 23U < msg[3])) return false;
        return true;
    }
    return kind <= 5U;
}

/* Copies a decoded Basic ID into the result unless an earlier container of
 * the same frame already supplied one. */
static void lk_odid_keep_(char id[LK_ID_LEN], const char found[LK_ID_LEN])
{
    if(id[0] == '\0') memcpy(id, found, LK_ID_LEN);
}

/* Decodes one message or message pack. The Basic ID goes to id only when the
 * whole container is accepted, and never replaces an ID already there. */
static bool lk_odid_decode_(const uint8_t *d, size_t n, char id[LK_ID_LEN])
{
    char found[LK_ID_LEN] = {0};
    bool ok = false;
    if(d == NULL || n == 0U) return false;
    if((d[0] >> 4) == 0xFU)
    {
        if(n < 3U || d[1] != 25U) return false;
        const size_t count = d[2];
        if(count < 1U || count > 9U || n != 3U + count * 25U) return false;
        unsigned seen[6] = {0};
        for(size_t i = 0; i < count; ++i)
        {
            const uint8_t kind = (uint8_t)(d[3 + i * 25U] >> 4);
            if(kind > 5U) return false;
            seen[kind]++;
        }
        if(seen[0] > 2U || seen[1] > 1U || seen[3] > 1U || seen[4] > 1U || seen[5] > 1U) return false;
        for(size_t i = 0; i < count; ++i)
        {
            ok |= lk_odid_message_(d + 3 + i * 25U, found);
        }
    }
    else
    {
        if(n != 25U || (d[0] >> 4) > 5U) return false;
        ok = lk_odid_message_(d, found);
    }
    if(ok) lk_odid_keep_(id, found);
    return ok;
}

/* Wi-Fi NAN service discovery frame carrying OpenDroneID. The Basic ID is
 * kept only when the whole frame is accepted. */
static bool lk_odid_nan_(const uint8_t *p, size_t n, char id[LK_ID_LEN])
{
    static const uint8_t header[6] = {4, 9, 0x50, 0x6f, 0x9a, 0x13};
    static const uint8_t service[6] = {0x88, 0x69, 0x19, 0x9d, 0x92, 0x09};
    char first[LK_ID_LEN] = {0};
    bool found = false;
    if(n < 30U || memcmp(p + 24, header, sizeof(header)) != 0) return false;
    for(size_t at = 30; at < n;)
    {
        if(n - at < 3U) return false;
        const uint8_t type = p[at];
        const size_t len = (size_t)p[at + 1] | ((size_t)p[at + 2] << 8);
        at += 3U;
        if(len > n - at) return false;
        const uint8_t *d = p + at;
        if(type == 3U && len >= 11U && memcmp(d, service, sizeof(service)) == 0 && d[8] == 0x10U)
        {
            const size_t info = d[9];
            if(info != len - 10U || info < 4U || !lk_odid_decode_(d + 11, info - 1U, first)) return false;
            found = true;
        }
        at += len;
    }
    if(found) lk_odid_keep_(id, first);
    return found;
}

/* ======================================================================== */
/* Axon evidence (reference axon.h, AXEOFF public signature set)            */
/* ======================================================================== */

enum
{
    AXON_COMPANY = 1, AXON_SERVICE = 2, AXON_OUI = 4, AXON_COMPAT = 8,
    AXON_NAME = 16, AXON_RESEARCH = 32, AXON_BWC = 64, AXON_BODYCAM_VENDOR = 128,
};

static lk_match_t lk_axon_match_(uint8_t s)
{
    if((s & (AXON_COMPANY | AXON_SERVICE)) == (AXON_COMPANY | AXON_SERVICE))
        return lk_m_(LK_CAT_AXON, LK_CONF_STRONG, "Axon/TASER CID 034D + service; recording unknown");
    if(s & AXON_BODYCAM_VENDOR)
        return lk_m_(LK_CAT_AXON, LK_CONF_MEDIUM, "WatchGuard / Digital Ally vendor; recording unknown");
    if(s & AXON_BWC)
        return lk_m_(LK_CAT_AXON, LK_CONF_MEDIUM, "BWCDEVICE body-camera payload marker; recording unknown");
    if(s & AXON_COMPANY)
        return lk_m_(LK_CAT_AXON, LK_CONF_MEDIUM, "Axon/TASER manufacturer CID 034D; recording unknown");
    if(s & AXON_SERVICE)
        return lk_m_(LK_CAT_AXON, LK_CONF_MEDIUM, "Axon service FC81/FE6B/FE6C; recording unknown");
    if(s & AXON_OUI)
        return lk_m_(LK_CAT_AXON, LK_CONF_MEDIUM, "Axon public/source OUI 00:25:DF; recording unknown");
    if(s & AXON_COMPAT)
        return lk_m_(LK_CAT_AXON, LK_CONF_WEAK, "AXEOFF UUID/address match; custom UUID or random address");
    if(s & AXON_NAME)
        return lk_m_(LK_CAT_AXON, LK_CONF_WEAK, "Axon / AB2 / AB3 / AB4 advertised name match");
    if(s & AXON_RESEARCH)
        return lk_m_(LK_CAT_AXON, LK_CONF_WEAK, "Axon research address match; shared radio vendor");
    return LK_NO_MATCH;
}

static bool lk_axon_service_id_(uint16_t id) { return id == 0xfc81U || id == 0xfe6bU || id == 0xfe6cU; }
static bool lk_axon_prefix_(const uint8_t *m) { return m[0] == 0 && m[1] == 0x25 && m[2] == 0xdf; }
static bool lk_bodycam_prefix_(const uint8_t *m)
{
    return m[0] == 0 && ((m[1] == 0x1d && m[2] == 0x96) || (m[1] == 0x23 && m[2] == 0xbd));
}
static bool lk_axon_research_prefix_(const uint8_t *m)
{
    return (m[0] == 0x28 && m[1] == 0x24 && m[2] == 0xff) || (m[0] == 0xe4 && m[1] == 0x05 && m[2] == 0x40);
}
static bool lk_axon_name_(const uint8_t *data, size_t size)
{
    char name[LK_NAME_LEN];
    lk_safe_text_(name, sizeof(name), data, size);
    return lk_contains_(name, "axon") || lk_contains_(name, "bodyworn") || lk_named_prefix_(name, "AB2") ||
           lk_named_prefix_(name, "AB3") || lk_named_prefix_(name, "AB4");
}

static lk_match_t lk_with_axon_(lk_match_t current, uint8_t signals)
{
    const lk_match_t next = lk_axon_match_(signals);
    if(next.confidence == LK_CONF_NONE) return current;
    /* An address clue must not replace a stronger decoded protocol payload. */
    if(current.confidence > next.confidence) return current;
    if(current.confidence == next.confidence &&
       lk_category_priority(current.category) > lk_category_priority(next.category))
        return current;
    return next;
}

/* Bluetooth-assigned 16-bit IDs, also as zero-extended 32-bit values or the
 * exact Bluetooth Base UUID. Custom UUIDs are never shortened. */
static bool lk_assigned_uuid16_(const uint8_t *d, size_t width, uint16_t *value)
{
    static const uint8_t base[12] = {0xfb, 0x34, 0x9b, 0x5f, 0x80, 0x00, 0x00, 0x80, 0x00, 0x10, 0x00, 0x00};
    if(width == 16U)
    {
        if(memcmp(d, base, sizeof(base)) != 0 || d[14] != 0 || d[15] != 0) return false;
        d += 12;
    }
    else if(width == 4U)
    {
        if(d[2] != 0 || d[3] != 0) return false;
    }
    else if(width != 2U)
    {
        return false;
    }
    *value = (uint16_t)(d[0] | ((uint16_t)d[1] << 8));
    return true;
}

/* ======================================================================== */
/* SD-card watch list                                                       */
/* ======================================================================== */

static const lk_rule_t *s_rules;
static size_t s_rule_count;

void lk_rules_set(const lk_rule_t *rules, size_t count)
{
    s_rules = count ? rules : NULL;
    s_rule_count = rules ? count : 0U;
}

static bool lk_parse_hex_bytes_(const char *s, uint8_t *out, size_t want)
{
    size_t got = 0;
    while(*s != '\0' && got < want)
    {
        if(*s == ':' || *s == '-' || *s == '.')
        {
            ++s;
            continue;
        }
        if(!isxdigit((unsigned char)s[0]) || !isxdigit((unsigned char)s[1])) return false;
        unsigned v = 0;
        for(int k = 0; k < 2; ++k)
        {
            const char c = (char)tolower((unsigned char)s[k]);
            v = (v << 4) | (unsigned)(isdigit((unsigned char)c) ? c - '0' : c - 'a' + 10);
        }
        out[got++] = (uint8_t)v;
        s += 2;
    }
    while(*s == ':' || *s == '-' || *s == '.') ++s;
    return got == want && *s == '\0';
}

static bool lk_parse_u16_(const char *s, uint16_t *out)
{
    if(s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    size_t n = strlen(s);
    if(n == 0U || n > 4U) return false;
    unsigned v = 0;
    for(size_t i = 0; i < n; ++i)
    {
        if(!isxdigit((unsigned char)s[i])) return false;
        const char c = (char)tolower((unsigned char)s[i]);
        v = (v << 4) | (unsigned)(isdigit((unsigned char)c) ? c - '0' : c - 'a' + 10);
    }
    *out = (uint16_t)v;
    return true;
}

static char *lk_trim_(char *s)
{
    while(*s == ' ' || *s == '\t') ++s;
    size_t n = strlen(s);
    while(n > 0U && (s[n - 1U] == ' ' || s[n - 1U] == '\t' || s[n - 1U] == '\r' || s[n - 1U] == '\n'))
        s[--n] = '\0';
    return s;
}

/* Names and SSIDs are matched after lk_safe_text_ turned every byte outside
 * printable ASCII into '?', so rule text gets the same mapping. A rule with
 * UTF-8 letters then still matches the name it was copied from. */
static void lk_printable_(char *s)
{
    for(; *s != '\0'; ++s)
    {
        if((unsigned char)*s < 32U || (unsigned char)*s >= 127U) *s = '?';
    }
}

int lk_rule_parse_line(const char *line, lk_rule_t *out)
{
    char buf[LK_RULE_LINE_MAX + 1U];
    char *field[4] = {NULL, NULL, NULL, NULL};
    int count = 0;
    if(line == NULL || out == NULL) return -1;
    /* A UTF-8 byte-order mark (Excel's "CSV UTF-8") is not part of the line. */
    if((unsigned char)line[0] == 0xefU && (unsigned char)line[1] == 0xbbU && (unsigned char)line[2] == 0xbfU)
        line += 3;
    if(strlen(line) >= sizeof(buf)) return -1;
    memcpy(buf, line, strlen(line) + 1U);
    char *s = lk_trim_(buf);
    if(*s == '\0' || *s == '#' || *s == ';') return 0;
    field[count++] = s;
    for(char *p = s; *p != '\0'; ++p)
    {
        if(*p == ',')
        {
            *p = '\0';
            if(count < 4) field[count++] = p + 1;
            else return -1;
        }
    }
    for(int i = 0; i < count; ++i) field[i] = lk_trim_(field[i]);
    if(lk_iequal_(field[0], "kind")) return 0; /* header row */
    if(count < 3) return -1;
    memset(out, 0, sizeof(*out));
    if(!lk_category_parse(field[2], &out->category)) return -1;
    const char *kind = field[0];
    const char *value = field[1];
    if(lk_iequal_(kind, "oui"))
    {
        out->kind = LK_RULE_OUI;
        if(!lk_parse_hex_bytes_(value, out->mac, 3)) return -1;
    }
    else if(lk_iequal_(kind, "mac"))
    {
        out->kind = LK_RULE_MAC;
        if(!lk_parse_hex_bytes_(value, out->mac, 6)) return -1;
    }
    else if(lk_iequal_(kind, "name") || lk_iequal_(kind, "ssid"))
    {
        out->kind = lk_iequal_(kind, "name") ? LK_RULE_NAME : LK_RULE_SSID;
        const size_t n = strlen(value);
        if(n == 0U || n >= sizeof(out->text)) return -1;
        memcpy(out->text, value, n + 1U);
        lk_printable_(out->text);
    }
    else if(lk_iequal_(kind, "company") || lk_iequal_(kind, "uuid16"))
    {
        out->kind = lk_iequal_(kind, "company") ? LK_RULE_COMPANY : LK_RULE_UUID16;
        if(!lk_parse_u16_(value, &out->id)) return -1;
    }
    else
    {
        return -1;
    }
    const char *label = (count >= 4 && field[3][0] != '\0') ? field[3] : value;
    (void)snprintf(out->label, sizeof(out->label), "%s", label);
    lk_printable_(out->label);
    return 1;
}

typedef struct
{
    const uint8_t *mac;
    const char *name;     /* BLE name, or NULL */
    const char *ssid;     /* beacon SSID, or NULL */
    const uint16_t *companies;
    size_t company_count;
    const uint16_t *uuids;
    size_t uuid_count;
} lk_rule_input_t;

static lk_match_t lk_apply_rules_(lk_match_t current, const lk_rule_input_t *in)
{
    const lk_rule_t *rules = s_rules;
    const size_t count = s_rule_count;
    if(rules == NULL || current.confidence >= LK_CONF_STRONG) return current;
    for(size_t i = 0; i < count; ++i)
    {
        const lk_rule_t *r = &rules[i];
        bool hit = false;
        switch(r->kind)
        {
            case LK_RULE_OUI: hit = in->mac != NULL && memcmp(in->mac, r->mac, 3) == 0; break;
            case LK_RULE_MAC: hit = in->mac != NULL && memcmp(in->mac, r->mac, 6) == 0; break;
            case LK_RULE_NAME: hit = in->name != NULL && in->name[0] != '\0' && lk_contains_(in->name, r->text); break;
            case LK_RULE_SSID: hit = in->ssid != NULL && in->ssid[0] != '\0' && lk_contains_(in->ssid, r->text); break;
            case LK_RULE_COMPANY:
                for(size_t k = 0; !hit && k < in->company_count; ++k) hit = in->companies[k] == r->id;
                break;
            case LK_RULE_UUID16:
                for(size_t k = 0; !hit && k < in->uuid_count; ++k) hit = in->uuids[k] == r->id;
                break;
            default: break;
        }
        if(hit) return lk_m_(r->category, LK_CONF_MEDIUM, r->label);
    }
    return current;
}

/* ======================================================================== */
/* BLE                                                                      */
/* ======================================================================== */

/* A legacy advertisement and its scan response (31 bytes each) carry at most
 * 14 16-bit UUIDs or 7 manufacturer fields per segment. */
#define LK_MAX_UUIDS     (28U)
#define LK_MAX_COMPANIES (14U)

typedef struct
{
    bool xuntong, lux, meta, findmy, flipper, meta_service, dult, axon_company, axon_service;
    bool smarttag, biscuit, flock_service, snap, snap_service, vuzix, chipolo, axon_bwc, raven;
    bool tile, google, ibeacon, ibeacon_extra, serial, google_service, drone_service, apple_pairing;
    bool remote_id;
    uint8_t raven_services;
    uint16_t appearance;
    uint16_t companies[LK_MAX_COMPANIES];
    size_t company_count;
    uint16_t uuids[LK_MAX_UUIDS];
    size_t uuid_count;
} lk_ble_state_t;

static void lk_ble_service_(lk_ble_state_t *st, uint16_t uuid)
{
    if(st->uuid_count < LK_MAX_UUIDS) st->uuids[st->uuid_count++] = uuid;
    st->findmy |= uuid == 0xfd44U;
    st->flipper |= uuid >= 0x3080U && uuid <= 0x3083U;
    st->axon_service |= lk_axon_service_id_(uuid);
    st->smarttag |= uuid == 0xfd5aU;
    st->meta_service |= uuid == 0xfd5fU || uuid == 0xfeb7U || uuid == 0xfeb8U;
    st->snap_service |= uuid == 0xfe45U;
    st->tile |= uuid == 0xfeedU || uuid == 0xfeecU || uuid == 0xfd84U;
    st->dult |= uuid == 0xfcb2U;
    st->chipolo |= uuid == 0xfe33U || uuid == 0xfe65U;
    st->serial |= uuid == 0x1101U;
    st->google_service |= uuid == 0xfeaaU;
    st->drone_service |= uuid == 0xfffaU;
    if(uuid >= 0x3100U && uuid <= 0x3500U && (uuid & 0xffU) == 0U)
    {
        st->raven = true;
        st->raven_services |= (uint8_t)(1U << ((uuid >> 8) - 0x31U));
    }
}

/* Parses one AD segment strictly (reference parseBle). Returns false at the
 * first malformed field; the caller then discards the payload's evidence. */
static bool lk_ble_segment_(const uint8_t *p, size_t n, lk_ble_state_t *st, lk_result_t *out)
{
    for(size_t o = 0; o < n;)
    {
        const uint8_t l = p[o++];
        if(l == 0U) return true; /* zero padding terminates this segment */
        if(l > n - o) return false;
        const uint8_t t = p[o];
        const uint8_t *d = p + o + 1;
        const size_t z = (size_t)l - 1U;
        if((t == 2 || t == 3) && (z % 2U)) return false;
        if((t == 4 || t == 5) && (z % 4U)) return false;
        if((t == 6 || t == 7) && (z % 16U)) return false;
        if(t == 0x16 && z < 2U) return false;
        if(t == 0x20 && z < 4U) return false;
        if(t == 0x21 && z < 16U) return false;
        if(t == 0x19 && z == 2U) st->appearance = (uint16_t)(d[0] | ((uint16_t)d[1] << 8));
        if((t == 8 || t == 9) && z > 0U) lk_safe_text_(out->name, sizeof(out->name), d, z);
        if(t == 0xff && z >= 2U)
        {
            const uint16_t id = (uint16_t)(d[0] | ((uint16_t)d[1] << 8));
            if(st->company_count < LK_MAX_COMPANIES) st->companies[st->company_count++] = id;
            st->axon_company |= id == 0x034dU;
            st->xuntong |= id == 0x09c8U;
            st->lux |= id == 0x0d53U;
            st->meta |= id == 0x01abU;
            st->vuzix |= id == 0x060cU;
            st->chipolo |= id == 0x08c3U;
            st->snap |= id == 0x03c2U;
            st->ibeacon |= id == 0x004cU && z >= 25U && d[2] == 2 && d[3] == 0x15;
            st->ibeacon_extra |= id == 0x004cU && z > 25U && d[2] == 2 && d[3] == 0x15;
            st->apple_pairing |= id == 0x004cU && z == 29U;
            if(id == 0x004cU && z >= 4U) st->findmy |= d[2] == 0x12 && d[3] == 0x19 && z >= 29U;
        }
        const size_t width = (t == 2 || t == 3 || t == 0x16) ? 2U
                           : (t == 4 || t == 5 || t == 0x20) ? 4U
                           : (t == 6 || t == 7 || t == 0x21) ? 16U : 0U;
        const bool service_data = t == 0x16 || t == 0x20 || t == 0x21;
        if(width != 0U)
        {
            for(size_t j = 0; j + width <= z; j += width)
            {
                uint16_t uuid;
                if(lk_assigned_uuid16_(d + j, width, &uuid)) lk_ble_service_(st, uuid);
                if(service_data) break;
            }
        }
        uint16_t data_uuid = 0;
        if(service_data && z > width && lk_assigned_uuid16_(d, width, &data_uuid))
        {
            const uint8_t *body = d + width;
            const size_t size = z - width;
            st->google |= data_uuid == 0xfeaaU && (body[0] == 0x40 || body[0] == 0x41) &&
                          (size == 21U || size == 22U || size == 33U || size == 34U);
            if(data_uuid == 0xfffaU && size >= 27U && body[0] == 0x0d &&
               lk_odid_decode_(body + 2, size - 2U, out->drone_id))
            {
                st->remote_id = true;
            }
        }
        if((t == 6 || t == 7 || t == 0x21) && z >= 16U)
        {
            static const uint8_t biscuit_id[16] = {0x4b, 0x91, 0x31, 0xc3, 0xc9, 0xc5, 0xcc, 0x8f,
                                                   0x9e, 0x45, 0xb5, 0x1f, 0x01, 0xc2, 0xaf, 0x4f};
            static const uint8_t flock_id[16] = {0x6f, 0x2e, 0x17, 0xdf, 0x14, 0x18, 0xe5, 0x9f,
                                                 0xa8, 0x46, 0x32, 0x95, 0x38, 0xbb, 0xcc, 0xe8};
            /* DULT UUID, little-endian AD representation (Marauder reference). */
            static const uint8_t dult_id[16] = {0x85, 0x2a, 0x9f, 0x57, 0xc5, 0x2a, 0xed, 0x88,
                                                0x26, 0xc2, 0xf4, 0x12, 0x01, 0x00, 0x19, 0x15};
            for(size_t j = 0; j + 16U <= z; j += 16U)
            {
                st->biscuit |= memcmp(d + j, biscuit_id, 16) == 0;
                st->flock_service |= memcmp(d + j, flock_id, 16) == 0;
                st->dult |= memcmp(d + j, dult_id, 16) == 0;
                if(t == 0x21) break;
            }
        }
        /* Field marker inside validated AD records; a name cannot forge it. */
        if((t == 0x21 || t == 0xff || t == 6 || t == 7) &&
           (lk_bytes_contain_(d, z, "BWCDEVICE") || lk_bytes_contain_(d, z, "ECIVEDCWB")))
        {
            st->axon_bwc = true;
        }
        o += l;
    }
    return true;
}

/* Axon signals of one AD segment, gathered leniently like the reference's
 * inspectAxonBle: a malformed UUID list or service-data field is skipped, a
 * zero length or a length overrun ends the segment, and only complete fields
 * count, so Axon fields next to a damaged one are still seen. */
static uint8_t lk_axon_ble_(const uint8_t *p, size_t n)
{
    uint8_t signals = 0;
    for(size_t o = 0; o < n;)
    {
        const uint8_t l = p[o++];
        if(l == 0U || l > n - o) break;
        const uint8_t t = p[o];
        const uint8_t *d = p + o + 1;
        const size_t z = (size_t)l - 1U;
        if(t == 0xff && z >= 2U && d[0] == 0x4dU && d[1] == 0x03U) signals |= AXON_COMPANY;
        if((t == 0xff || t == 0x21 || t == 6 || t == 7) &&
           (lk_bytes_contain_(d, z, "BWCDEVICE") || lk_bytes_contain_(d, z, "ECIVEDCWB")))
            signals |= AXON_BWC;
        if((t == 8 || t == 9) && lk_axon_name_(d, z)) signals |= AXON_NAME;
        const size_t width = (t == 2 || t == 3 || t == 0x16) ? 2U
                           : (t == 4 || t == 5 || t == 0x20) ? 4U
                           : (t == 6 || t == 7 || t == 0x21) ? 16U : 0U;
        const bool service_data = t == 0x16 || t == 0x20 || t == 0x21;
        if(width != 0U && z >= width && (service_data || z % width == 0U))
        {
            for(size_t j = 0; j + width <= z; j += width)
            {
                uint16_t uuid;
                if(lk_assigned_uuid16_(d + j, width, &uuid) && lk_axon_service_id_(uuid))
                {
                    signals |= AXON_SERVICE;
                }
                else if(width >= 4U)
                {
                    /* AXEOFF compatibility: partial 32/128-bit UUID match. */
                    const uint8_t *short_part = d + j + (width == 16U ? 12U : 0U);
                    if(lk_axon_service_id_((uint16_t)(short_part[0] | ((uint16_t)short_part[1] << 8))))
                        signals |= AXON_COMPAT;
                }
                if(service_data) break;
            }
        }
        o += l;
    }
    return signals;
}

bool lk_classify_ble(const uint8_t *adv, size_t adv_len,
                     const uint8_t *rsp, size_t rsp_len,
                     const uint8_t mac[6], uint8_t addr_type,
                     lk_result_t *out)
{
    lk_ble_state_t st;
    if(out == NULL || mac == NULL) return false;
    memset(out, 0, sizeof(*out));
    memset(&st, 0, sizeof(st));
    out->match = LK_NO_MATCH;
    const bool public_address = addr_type == 0U || addr_type == 2U;

    /* A malformed field in either segment invalidates the whole payload. */
    bool valid = true;
    if(adv != NULL && adv_len > 0U) valid = lk_ble_segment_(adv, adv_len, &st, out);
    if(valid && rsp != NULL && rsp_len > 0U) valid = lk_ble_segment_(rsp, rsp_len, &st, out);
    out->payload_valid = valid;

    /* Axon signals come from a separate lenient walk, so complete Axon
     * fields count even when the payload is malformed (reference axon.h). */
    uint8_t axon = 0;
    if(adv != NULL) axon |= lk_axon_ble_(adv, adv_len);
    if(rsp != NULL) axon |= lk_axon_ble_(rsp, rsp_len);
    /* Axon address clues (public identity addresses count as public). */
    if(lk_axon_prefix_(mac)) axon |= public_address ? AXON_OUI : AXON_COMPAT;
    if(public_address && lk_axon_research_prefix_(mac)) axon |= AXON_RESEARCH;
    if(public_address && lk_bodycam_prefix_(mac)) axon |= AXON_BODYCAM_VENDOR;

    lk_match_t m = LK_NO_MATCH;
    if(valid)
    {
        const char *name = out->name;
        m = lk_named_(name, true);
        /* Marauder isFlockCamera name + manufacturer rule, tightened. */
        bool penguin = strncmp(name, "Penguin-", 8) == 0 && strlen(name) == 18U;
        for(int i = 8; penguin && i < 18; ++i) penguin = isdigit((unsigned char)name[i]) != 0;
        bool numeric = strlen(name) == 10U;
        for(int i = 0; numeric && i < 10; ++i) numeric = isdigit((unsigned char)name[i]) != 0;

        if(st.remote_id)
            m = lk_m_(LK_CAT_DRONE, LK_CONF_STRONG, "Decoded Remote ID broadcast; identity self-reported");
        else if(st.axon_bwc)
            m = lk_m_(LK_CAT_AXON, LK_CONF_MEDIUM, "BWCDEVICE body-camera payload marker; recording unknown");
        else if(st.axon_company || st.axon_service)
            m = lk_m_(LK_CAT_AXON, (st.axon_company && st.axon_service) ? LK_CONF_STRONG : LK_CONF_MEDIUM,
                      "Axon/TASER company or member service ID; recording unknown");
        else if(st.flock_service)
            m = lk_m_(LK_CAT_FLOCK, LK_CONF_STRONG, "Flock accessory 128-bit service; camera unverified");
        else if(st.xuntong && (penguin || numeric || lk_equal_name_(name, "FS Ext Battery")))
            m = lk_m_(LK_CAT_FLOCK, LK_CONF_MEDIUM, "Xuntong company + Flock battery name");
        else if((st.lux || st.meta) && st.meta_service)
            m = lk_m_(LK_CAT_GLASSES, LK_CONF_MEDIUM, "Meta/Luxottica + Meta service; recording unknown");
        else if(st.snap && st.snap_service)
            m = lk_m_(LK_CAT_GLASSES, LK_CONF_MEDIUM, "Snap company + FE45 service; recording unknown");
        else if(st.raven)
            m = lk_m_(LK_CAT_RAVEN, st.raven_services == 0x1fU ? LK_CONF_STRONG : LK_CONF_MEDIUM,
                      "Raven research service IDs; spoofable, not field-tested");
        else if(st.biscuit && lk_named_prefix_(name, "biscuit"))
            m = lk_m_(LK_CAT_HACKTOOL, LK_CONF_MEDIUM, "Biscuit name + service; model unverified");
        else if(st.smarttag)
            m = lk_m_(LK_CAT_SMARTTAG, LK_CONF_MEDIUM, "Samsung FD5A service; owner/model unknown");
        else if(st.google)
            m = lk_m_(LK_CAT_GOOGLE, LK_CONF_STRONG, "Find Hub 40/41 frame and valid EID length");
        else if(st.chipolo)
            m = lk_m_(LK_CAT_GOOGLE, LK_CONF_WEAK, "Chipolo identifier; network/model unverified");
        else if(st.tile)
            m = lk_m_(LK_CAT_TILE, LK_CONF_MEDIUM, "Tile-assigned service; owner unknown");
        else if(st.findmy)
            m = lk_m_(LK_CAT_AIRTAG, LK_CONF_MEDIUM, "Find My protocol; AirTag or other accessory");
        else if(st.dult)
            m = lk_m_(LK_CAT_AIRTAG, LK_CONF_MEDIUM, "DULT tracker service; owner unknown");
        else if(st.flipper)
            m = lk_m_(LK_CAT_FLIPPER, st.appearance == 0x8600U ? LK_CONF_MEDIUM : LK_CONF_WEAK,
                      "Flipper Zero service; activity unverified");
        else if(st.ibeacon)
            m = lk_m_(LK_CAT_IBEACON, st.ibeacon_extra ? LK_CONF_WEAK : LK_CONF_STRONG,
                      "iBeacon format; common benign proximity beacon");
        else if(st.serial && m.confidence == LK_CONF_NONE)
            m = lk_m_(LK_CAT_SKIMMER, LK_CONF_WEAK, "Serial service; common benign module");
        else if(st.lux && m.confidence == LK_CONF_NONE)
            m = lk_m_(LK_CAT_GLASSES, LK_CONF_WEAK, "Luxottica company only; product unverified");
        else if((st.snap || st.snap_service || st.meta || st.vuzix) && m.confidence == LK_CONF_NONE)
            m = lk_m_(LK_CAT_GLASSES, LK_CONF_WEAK, "Glasses-vendor identifier; model unverified");
        else if(m.confidence == LK_CONF_NONE)
        {
            if(st.meta_service)
                m = lk_m_(LK_CAT_GLASSES, LK_CONF_WEAK, "Meta service only; glasses not established");
            else if(st.xuntong)
                m = lk_m_(LK_CAT_FLOCK, LK_CONF_WEAK, "Xuntong module company; camera/battery unverified");
            else if(st.google_service)
                m = lk_m_(LK_CAT_GOOGLE, LK_CONF_WEAK, "FEAA shared with Eddystone; tracker unverified");
            else if(st.drone_service)
                m = lk_m_(LK_CAT_DRONE, LK_CONF_WEAK, "FFFA service; no valid Remote ID decoded");
            else if(st.apple_pairing)
                m = lk_m_(LK_CAT_AIRTAG, LK_CONF_WEAK, "Apple pairing-size advert; may be AirPods");
        }
    }
    else
    {
        /* Malformed payload: its name, services and IDs are untrusted and
         * dropped. Axon signals from complete fields (above) and address
         * evidence (below) still apply. The reference keeps only the Axon
         * signals; LOOKOUT also keeps address evidence on purpose, because
         * it describes the transmitter, not the payload (docs/LOOKOUT.md). */
        out->name[0] = '\0';
        out->drone_id[0] = '\0';
    }
    m = lk_address_hint(mac, public_address, m);
    m = lk_with_axon_(m, axon);

    lk_rule_input_t rin = {
        .mac = mac,
        .name = valid ? out->name : NULL,
        .ssid = NULL,
        .companies = st.companies,
        .company_count = valid ? st.company_count : 0U,
        .uuids = st.uuids,
        .uuid_count = valid ? st.uuid_count : 0U,
    };
    m = lk_apply_rules_(m, &rin);

    out->remote_id = valid && st.remote_id;
    out->match = m;
    return m.category != LK_CAT_NONE && m.confidence != LK_CONF_NONE;
}

/* ======================================================================== */
/* Wi-Fi                                                                    */
/* ======================================================================== */

/* Reference validSecurityIE: an RSN (48) or WPA vendor element needs version
 * 1, a group cipher, non-empty pairwise and AKM suite lists that fit, then
 * optional capabilities, PMKIDs (RSN only) and a group management cipher. */
static bool lk_security_ie_ok_(const uint8_t *d, size_t n, bool rsn)
{
    if(n < 8U || d[0] != 1U || d[1] != 0U) return false;
    size_t at = 6;
    for(int list = 0; list < 2; ++list)
    {
        if(n - at < 2U) return false;
        const size_t count = (size_t)d[at] | ((size_t)d[at + 1] << 8);
        at += 2U;
        if(count == 0U || count > (n - at) / 4U) return false;
        at += count * 4U;
    }
    if(at == n) return true;
    if(n - at < 2U) return false;
    at += 2U; /* capabilities */
    if(at == n) return true;
    if(!rsn || n - at < 2U) return false;
    const size_t pmkids = (size_t)d[at] | ((size_t)d[at + 1] << 8);
    at += 2U;
    if(pmkids > (n - at) / 16U) return false;
    at += pmkids * 16U;
    return at == n || n - at == 4U; /* optional group management cipher */
}

/* Axon name evidence from the SSIDs of a beacon or probe response, gathered
 * like the reference's inspectAxonWifi: every other element is skipped and
 * the walk stops only at a length overrun. A probe request is not used,
 * because a directed probe's SSID names its destination, not its sender. */
static uint8_t lk_axon_wifi_names_(const uint8_t *p, size_t n)
{
    uint8_t signals = 0;
    for(size_t at = 36; at + 2U <= n;)
    {
        const uint8_t id = p[at++];
        const uint8_t len = p[at++];
        if(len > n - at) break;
        if(id == 0U && len > 0U && len <= 32U && lk_axon_name_(p + at, len)) signals |= AXON_NAME;
        at += len;
    }
    return signals;
}

/* Bounded extraction of a Pwnagotchi peer name from beacon text. Adapted,
 * through Dragon Detector, from ESP32 Marauder's beaconSnifferCallback /
 * processPwnagotchiBeacon (MIT, Copyright (c) 2020 Just Call Me Koko). */
static bool lk_peer_name_(const uint8_t *data, size_t size, char *name, size_t cap)
{
    if(cap == 0U || !lk_bytes_contain_(data, size, "\"pwnd_tot\"")) return false;
    for(size_t i = 0; i + 6U < size; ++i)
    {
        if(memcmp(data + i, "\"name\"", 6) != 0) continue;
        size_t p = i + 6U;
        while(p < size && (data[p] == ' ' || data[p] == '\t')) ++p;
        if(p == size || data[p++] != ':') continue;
        while(p < size && (data[p] == ' ' || data[p] == '\t')) ++p;
        if(p == size || data[p++] != '"') continue;
        const size_t start = p;
        while(p < size && data[p] != '"')
        {
            if(data[p] < 32U || data[p] > 126U || data[p] == '\\') return false;
            ++p;
        }
        if(p == size || p == start) return false;
        lk_safe_text_(name, cap, data + start, p - start);
        return true;
    }
    return false;
}

bool lk_classify_wifi(const uint8_t *p, size_t n, lk_result_t *out)
{
    if(out == NULL) return false;
    memset(out, 0, sizeof(*out));
    out->match = LK_NO_MATCH;
    if(p == NULL || n < 24U || (p[0] & 3U) != 0U) return false;
    const uint8_t type = (uint8_t)((p[0] >> 2) & 3U);
    const uint8_t sub = (uint8_t)(p[0] >> 4);
    if(type != 0U && type != 2U) return false;
    const uint8_t *source = p + 10;
    const bool protected_frame = (p[1] & 0x40U) != 0U;
    const bool beacon = type == 0U && (sub == 8U || sub == 5U);
    const bool probe = type == 0U && sub == 4U;
    const bool deauth = type == 0U && (sub == 12U || sub == 10U);
    lk_match_t m = LK_NO_MATCH;
    uint8_t axon = 0;
    bool valid = true;
    char ssid[LK_NAME_LEN] = {0};

    /* A deauthentication or disassociation frame needs its reason code. */
    if(deauth && n < 26U) valid = false;

    if(beacon || probe)
    {
        size_t off = beacon ? 36U : 24U;
        if(n < off) valid = false;
        while(valid && off + 2U <= n)
        {
            const uint8_t id = p[off];
            const uint8_t len = p[off + 1];
            off += 2U;
            if(len > n - off)
            {
                valid = false;
                break;
            }
            const uint8_t *body = p + off;
            if(id == 0U)
            {
                if(len > 32U)
                {
                    valid = false;
                    break;
                }
                lk_safe_text_(ssid, sizeof(ssid), body, len);
            }
            /* RSN and WPA elements must be well formed (reference parseWifi). */
            if(id == 48U && !lk_security_ie_ok_(body, len, true))
            {
                valid = false;
                break;
            }
            if(id == 221U && len >= 4U && body[0] == 0x00 && body[1] == 0x50 && body[2] == 0xf2 && body[3] == 0x01 &&
               !lk_security_ie_ok_(body + 4, (size_t)len - 4U, false))
            {
                valid = false;
                break;
            }
            if(id == 3U && len == 1U) out->channel = body[0];
            if(beacon && id == 221U && len >= 8U && body[0] == 0xfa && body[1] == 0x0b && body[2] == 0xbc &&
               body[3] == 0x0d && lk_odid_decode_(body + 5, (size_t)len - 5U, out->drone_id))
            {
                out->remote_id = true;
            }
            off += len;
        }
        if(valid && off != n) valid = false;
        if(valid)
        {
            if(beacon)
            {
                (void)snprintf(out->name, sizeof(out->name), "%s", ssid);
                m = lk_named_(ssid, false);
            }
            /* Exact wildcard probe IE order/vendor bytes + Flock research OUI. */
            if(probe && lk_flock_prefix_(source))
            {
                static const uint8_t ids[8] = {0, 2, 12, 127, 221, 45, 191, 221};
                static const uint8_t v1[7] = {0x50, 0x6f, 0x9a, 0x16, 3, 1, 3};
                static const uint8_t v2[7] = {0x00, 0x50, 0xf2, 8, 0, 0, 0};
                size_t at = 24, k = 0;
                bool exact = true;
                while(at + 2U <= n)
                {
                    const uint8_t id = p[at++];
                    const uint8_t z = p[at++];
                    if(z > n - at)
                    {
                        exact = false;
                        break;
                    }
                    if(k >= sizeof(ids) || id != ids[k]) exact = false;
                    if(k == 0U && z != 0U) exact = false;
                    if(k == 4U && (z != sizeof(v1) || memcmp(p + at, v1, sizeof(v1)) != 0)) exact = false;
                    if(k == 7U && (z != sizeof(v2) || memcmp(p + at, v2, sizeof(v2)) != 0)) exact = false;
                    at += z;
                    ++k;
                }
                if(exact && k == sizeof(ids))
                    m = lk_m_(LK_CAT_FLOCK, LK_CONF_MEDIUM, "Flock OUI + wildcard probe IE fingerprint; spoofable");
            }
            char peer[LK_NAME_LEN];
            static const uint8_t pwn[6] = {0xde, 0xad, 0xbe, 0xef, 0xde, 0xad};
            if(beacon && n > 36U && lk_peer_name_(p + 36, n - 36U, peer, sizeof(peer)))
            {
                m = lk_m_(LK_CAT_HACKTOOL, memcmp(source, pwn, 6) == 0 ? LK_CONF_STRONG : LK_CONF_MEDIUM,
                          "Pwnagotchi peer name + counter fields; spoofable");
                (void)snprintf(out->name, sizeof(out->name), "%s", peer);
            }
            else if(m.confidence == LK_CONF_NONE && source[0] == 0x00 && source[1] == 0x13 && source[2] == 0x37)
            {
                m = lk_m_(LK_CAT_HACKTOOL, LK_CONF_WEAK, "Marauder OUI heuristic; Pager model unverified");
            }
        }
        else
        {
            out->remote_id = false;
            out->drone_id[0] = '\0';
            out->channel = 0;
        }
    }
    if(type == 0U && sub == 13U && !protected_frame && lk_odid_nan_(p, n, out->drone_id))
    {
        out->remote_id = true;
    }
    if(out->remote_id)
        m = lk_m_(LK_CAT_DRONE, LK_CONF_STRONG, "Decoded Remote ID broadcast; identity self-reported");

    /* Address evidence applies whether or not the body parsed. The reference
     * applies it to well-formed frames only; LOOKOUT keeps it on purpose,
     * because it describes the transmitter (docs/LOOKOUT.md). */
    m = lk_address_hint(source, true, m);
    if(beacon) axon |= lk_axon_wifi_names_(p, n);
    if(lk_axon_prefix_(source)) axon |= AXON_OUI;
    else if(lk_bodycam_prefix_(source)) axon |= AXON_BODYCAM_VENDOR;
    else if(lk_axon_research_prefix_(source)) axon |= AXON_RESEARCH;
    m = lk_with_axon_(m, axon);

    lk_rule_input_t rin = {
        .mac = source,
        .name = NULL,
        .ssid = (beacon && valid) ? ssid : NULL,
    };
    m = lk_apply_rules_(m, &rin);

    out->payload_valid = valid;
    out->match = m;
    return m.category != LK_CAT_NONE && m.confidence != LK_CONF_NONE;
}
