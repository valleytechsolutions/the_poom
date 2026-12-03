// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM
//
/*
 * Host tests for the LOOKOUT signature classifier.
 * Build and run (Linux/macOS/MSYS):
 *   cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined
 *      -I applications/poom_lookout/include -I applications/poom_lookout/src
 *      applications/poom_lookout/src/poom_lookout_sig.c tests/host/test_lookout_sig.c
 *      -o build-host/test_lookout_sig && ./build-host/test_lookout_sig
 * Windows: tests/host/run_lookout_tests.ps1
 *
 * Every evidence text the classifier can report must come out of at least
 * one fixture here: test_coverage() reads poom_lookout_sig.c and fails for
 * any lk_m_() outcome that no test produced, apart from the few listed
 * there that a stronger rule always replaces.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "poom_lookout_sig.h"

/* The generated vendor table, to check every row's lookup and evidence. */
#include "lookout_vendor_table.inc"

static int s_fail;
static int s_pass;

#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if(cond) { ++s_pass; }                                                   \
        else { ++s_fail; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg); }   \
    } while(0)

static const uint8_t MAC_RANDOM[6] = {0xC2, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t MAC_PLAIN[6] = {0x5C, 0xF3, 0x70, 0x11, 0x22, 0x33};
static const uint8_t MAC_LOCAL[6] = {0x02, 0x00, 0x00, 1, 2, 3};

/* ---- Evidence texts seen in results (copied: rule labels are not static) */
#define SEEN_MAX (160U)
static char s_seen[SEEN_MAX][96];
static size_t s_seen_count;

static void seen_(const lk_result_t *r)
{
    const char *e = r->match.evidence;
    if(e == NULL) return;
    for(size_t i = 0; i < s_seen_count; ++i)
    {
        if(strcmp(s_seen[i], e) == 0) return;
    }
    if(s_seen_count < SEEN_MAX) snprintf(s_seen[s_seen_count++], sizeof(s_seen[0]), "%s", e);
}

static lk_result_t ble2(const uint8_t *adv, size_t n, const uint8_t *rsp, size_t rn, const uint8_t *mac, uint8_t type)
{
    lk_result_t r;
    (void)lk_classify_ble(adv, n, rsp, rn, mac, type, &r);
    seen_(&r);
    return r;
}

static lk_result_t ble(const uint8_t *adv, size_t n, const uint8_t *mac, uint8_t type)
{
    return ble2(adv, n, NULL, 0, mac, type);
}

static lk_result_t wifi(const uint8_t *f, size_t n)
{
    lk_result_t r;
    (void)lk_classify_wifi(f, n, &r);
    seen_(&r);
    return r;
}

static bool is_(const lk_result_t *r, uint8_t category, uint8_t confidence, const char *evidence)
{
    return r->match.category == category && r->match.confidence == confidence &&
           (evidence == NULL || strcmp(r->match.evidence, evidence) == 0);
}

/* One AD structure holding a complete local name. */
static size_t name_ad_(uint8_t *out, const char *name)
{
    const size_t l = strlen(name);
    out[0] = (uint8_t)(l + 1U);
    out[1] = 0x09;
    memcpy(out + 2, name, l);
    return l + 2U;
}

static lk_result_t ble_name_(const char *name, const uint8_t *mac, uint8_t type)
{
    uint8_t adv[31];
    return ble(adv, name_ad_(adv, name), mac, type);
}

static size_t beacon(uint8_t *f, const uint8_t mac[6], const char *ssid, const uint8_t *extra, size_t extra_len)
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
    if(extra != NULL)
    {
        memcpy(f + n, extra, extra_len);
        n += extra_len;
    }
    return n;
}

/* Probe request with a wildcard SSID and one rates element. */
static size_t probe_req(uint8_t *f, const uint8_t mac[6])
{
    memset(f, 0, 32);
    f[0] = 0x40;
    memset(f + 4, 0xff, 6);
    memcpy(f + 10, mac, 6);
    memset(f + 16, 0xff, 6);
    size_t n = 24;
    f[n++] = 0;
    f[n++] = 0;
    f[n++] = 1;
    f[n++] = 1;
    f[n++] = 0x82;
    return n;
}

static lk_result_t ssid_(const char *ssid)
{
    uint8_t f[96];
    return wifi(f, beacon(f, MAC_LOCAL, ssid, NULL, 0));
}

/* ======================================================================== */

static void test_ble(void)
{
    lk_result_t r;

    /* Axon: manufacturer 0x034D + service 0xFC81 -> strong. */
    const uint8_t axon[] = {3, 0xff, 0x4d, 0x03, 3, 0x03, 0x81, 0xfc};
    r = ble(axon, sizeof(axon), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_STRONG, "Axon/TASER CID 034D + service; recording unknown"),
          "axon company+service strong");

    const uint8_t axon_cid[] = {3, 0xff, 0x4d, 0x03};
    r = ble(axon_cid, sizeof(axon_cid), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_MEDIUM, "Axon/TASER manufacturer CID 034D; recording unknown"),
          "axon company medium");

    const uint8_t axon_svc[] = {3, 0x03, 0x6b, 0xfe};
    r = ble(axon_svc, sizeof(axon_svc), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_MEDIUM, "Axon service FC81/FE6B/FE6C; recording unknown"), "axon service");

    const uint8_t axon_mac[6] = {0x00, 0x25, 0xdf, 1, 2, 3};
    const uint8_t empty[] = {2, 0x01, 0x06};
    r = ble(empty, sizeof(empty), axon_mac, 0);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_MEDIUM, "Axon public/source OUI 00:25:DF; recording unknown"),
          "axon public OUI medium");
    r = ble(empty, sizeof(empty), axon_mac, 1);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_WEAK, "AXEOFF UUID/address match; custom UUID or random address"),
          "axon random OUI weak");
    const uint8_t watchguard[6] = {0x00, 0x1d, 0x96, 1, 2, 3};
    r = ble(empty, sizeof(empty), watchguard, 0);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_MEDIUM, "WatchGuard / Digital Ally vendor; recording unknown"),
          "watchguard body-camera vendor");
    const uint8_t research[6] = {0x28, 0x24, 0xff, 1, 2, 3};
    r = ble(empty, sizeof(empty), research, 0);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_WEAK, "Axon research address match; shared radio vendor"),
          "axon research address");
    r = ble_name_("Axon Body 3", MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_WEAK, "Axon / AB2 / AB3 / AB4 advertised name match"), "axon name");
    r = ble_name_("AB3 Cam", MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_WEAK, "Axon / AB2 / AB3 / AB4 advertised name match"), "AB3 name");

    /* AXEOFF partial 128-bit UUID compatibility. */
    uint8_t axon128[18] = {17, 0x07};
    memset(axon128 + 2, 0x11, 16);
    axon128[2 + 12] = 0x6b;
    axon128[2 + 13] = 0xfe;
    r = ble(axon128, sizeof(axon128), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_WEAK, NULL), "axon partial uuid weak");

    const uint8_t bwc[] = {12, 0xff, 0x99, 0x09, 'B', 'W', 'C', 'D', 'E', 'V', 'I', 'C', 'E'};
    r = ble(bwc, sizeof(bwc), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_MEDIUM, "BWCDEVICE body-camera payload marker; recording unknown"),
          "BWCDEVICE marker");

    /* Meta, Snap and other glasses. */
    const uint8_t meta[] = {3, 0xff, 0x53, 0x0d, 3, 0x03, 0x5f, 0xfd};
    r = ble(meta, sizeof(meta), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_GLASSES, LK_CONF_MEDIUM, NULL), "meta composite");
    const uint8_t lux[] = {3, 0xff, 0x53, 0x0d};
    r = ble(lux, sizeof(lux), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_GLASSES, LK_CONF_WEAK, "Luxottica company only; product unverified"), "luxottica only weak");
    const uint8_t snap[] = {3, 0xff, 0xc2, 0x03, 3, 0x03, 0x45, 0xfe};
    r = ble(snap, sizeof(snap), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_GLASSES, LK_CONF_MEDIUM, "Snap company + FE45 service; recording unknown"), "snap composite");
    const uint8_t vuzix[] = {3, 0xff, 0x0c, 0x06};
    r = ble(vuzix, sizeof(vuzix), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_GLASSES, LK_CONF_WEAK, "Glasses-vendor identifier; model unverified"), "vuzix company");
    const uint8_t meta_svc[] = {3, 0x03, 0x5f, 0xfd};
    r = ble(meta_svc, sizeof(meta_svc), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_GLASSES, LK_CONF_WEAK, "Meta service only; glasses not established"), "meta service only");
    r = ble_name_("Ray-Ban", MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_GLASSES, LK_CONF_WEAK, "Advertised camera-glasses name") && strcmp(r.name, "Ray-Ban") == 0,
          "ray-ban name");

    /* AirTag / Find My: Apple 0x004C type 0x12 length 0x19, full payload. */
    uint8_t findmy[31] = {30, 0xff, 0x4c, 0x00, 0x12, 0x19};
    r = ble(findmy, sizeof(findmy), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AIRTAG, LK_CONF_MEDIUM, "Find My protocol; AirTag or other accessory"), "find my medium");
    const uint8_t findmy_short[] = {6, 0xff, 0x4c, 0x00, 0x12, 0x02, 0x00};
    r = ble(findmy_short, sizeof(findmy_short), MAC_RANDOM, 1);
    CHECK(r.match.confidence == LK_CONF_NONE, "short apple 0x12 not a tracker");
    uint8_t pairing[31] = {30, 0xff, 0x4c, 0x00, 0x07, 0x19};
    r = ble(pairing, sizeof(pairing), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AIRTAG, LK_CONF_WEAK, "Apple pairing-size advert; may be AirPods"), "apple pairing size");
    const uint8_t dult[] = {3, 0x03, 0xb2, 0xfc};
    r = ble(dult, sizeof(dult), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AIRTAG, LK_CONF_MEDIUM, "DULT tracker service; owner unknown"), "dult 16-bit");
    const uint8_t dult128[] = {17, 0x07, 0x85, 0x2a, 0x9f, 0x57, 0xc5, 0x2a, 0xed, 0x88,
                               0x26, 0xc2, 0xf4, 0x12, 0x01, 0x00, 0x19, 0x15};
    r = ble(dult128, sizeof(dult128), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_AIRTAG, LK_CONF_MEDIUM, "DULT tracker service; owner unknown"), "dult 128-bit");

    const uint8_t smarttag[] = {3, 0x03, 0x5a, 0xfd};
    r = ble(smarttag, sizeof(smarttag), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_SMARTTAG, LK_CONF_MEDIUM, "Samsung FD5A service; owner/model unknown"), "smarttag FD5A");

    const uint8_t tile[] = {3, 0x03, 0xed, 0xfe};
    r = ble(tile, sizeof(tile), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_TILE, LK_CONF_MEDIUM, "Tile-assigned service; owner unknown"), "tile FEED");

    uint8_t google[3 + 21 + 1] = {24, 0x16, 0xaa, 0xfe, 0x40};
    r = ble(google, sizeof(google), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_GOOGLE, LK_CONF_STRONG, "Find Hub 40/41 frame and valid EID length"), "find hub EID strong");
    const uint8_t eddystone[] = {6, 0x16, 0xaa, 0xfe, 0x10, 0x00, 0x00};
    r = ble(eddystone, sizeof(eddystone), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_GOOGLE, LK_CONF_WEAK, "FEAA shared with Eddystone; tracker unverified"), "plain eddystone weak");
    const uint8_t chipolo[] = {3, 0xff, 0xc3, 0x08};
    r = ble(chipolo, sizeof(chipolo), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_GOOGLE, LK_CONF_WEAK, "Chipolo identifier; network/model unverified"), "chipolo company");

    /* Flock accessory 128-bit service, Xuntong battery modules. */
    const uint8_t flock[] = {17, 0x07, 0x6f, 0x2e, 0x17, 0xdf, 0x14, 0x18, 0xe5, 0x9f,
                             0xa8, 0x46, 0x32, 0x95, 0x38, 0xbb, 0xcc, 0xe8};
    r = ble(flock, sizeof(flock), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_FLOCK, LK_CONF_STRONG, "Flock accessory 128-bit service; camera unverified"),
          "flock service strong");
    const uint8_t penguin[] = {19, 0x09, 'P', 'e', 'n', 'g', 'u', 'i', 'n', '-', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0',
                               3, 0xff, 0xc8, 0x09};
    r = ble(penguin, sizeof(penguin), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_FLOCK, LK_CONF_MEDIUM, "Xuntong company + Flock battery name"), "penguin + xuntong");
    const uint8_t xuntong[] = {3, 0xff, 0xc8, 0x09};
    r = ble(xuntong, sizeof(xuntong), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_FLOCK, LK_CONF_WEAK, "Xuntong module company; camera/battery unverified"), "xuntong only");

    /* Flipper. */
    const uint8_t flipper[] = {3, 0x03, 0x82, 0x30, 3, 0x19, 0x00, 0x86};
    r = ble(flipper, sizeof(flipper), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_FLIPPER, LK_CONF_MEDIUM, "Flipper Zero service; activity unverified"), "flipper + appearance");
    const uint8_t flipper_svc[] = {3, 0x03, 0x82, 0x30};
    r = ble(flipper_svc, sizeof(flipper_svc), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_FLIPPER, LK_CONF_WEAK, "Flipper Zero service; activity unverified"), "flipper service only");

    /* iBeacon. */
    uint8_t ibeacon[27] = {26, 0xff, 0x4c, 0x00, 0x02, 0x15};
    r = ble(ibeacon, sizeof(ibeacon), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_IBEACON, LK_CONF_STRONG, "iBeacon format; common benign proximity beacon"), "ibeacon");
    uint8_t ibeacon_x[28] = {27, 0xff, 0x4c, 0x00, 0x02, 0x15};
    r = ble(ibeacon_x, sizeof(ibeacon_x), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_IBEACON, LK_CONF_WEAK, NULL), "ibeacon with extra bytes weak");

    /* Raven: all five services -> strong, fewer -> medium. */
    const uint8_t raven[] = {11, 0x03, 0x00, 0x31, 0x00, 0x32, 0x00, 0x33, 0x00, 0x34, 0x00, 0x35};
    r = ble(raven, sizeof(raven), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_RAVEN, LK_CONF_STRONG, "Raven research service IDs; spoofable, not field-tested"),
          "raven strong");
    const uint8_t raven2[] = {5, 0x03, 0x00, 0x31, 0x00, 0x32};
    r = ble(raven2, sizeof(raven2), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_RAVEN, LK_CONF_MEDIUM, NULL), "raven medium");

    /* Biscuit: name + service, name only. */
    uint8_t biscuit[31];
    size_t bn = name_ad_(biscuit, "Biscuit");
    const uint8_t biscuit_id[16] = {0x4b, 0x91, 0x31, 0xc3, 0xc9, 0xc5, 0xcc, 0x8f,
                                    0x9e, 0x45, 0xb5, 0x1f, 0x01, 0xc2, 0xaf, 0x4f};
    biscuit[bn++] = 17;
    biscuit[bn++] = 0x07;
    memcpy(biscuit + bn, biscuit_id, 16);
    bn += 16;
    r = ble(biscuit, bn, MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_HACKTOOL, LK_CONF_MEDIUM, "Biscuit name + service; model unverified"), "biscuit + service");

    /* Serial module service, drone service without a Remote ID. */
    const uint8_t serial[] = {3, 0x03, 0x01, 0x11};
    r = ble(serial, sizeof(serial), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_SKIMMER, LK_CONF_WEAK, "Serial service; common benign module"), "serial service");
    const uint8_t fffa[] = {3, 0x03, 0xfa, 0xff};
    r = ble(fffa, sizeof(fffa), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_DRONE, LK_CONF_WEAK, "FFFA service; no valid Remote ID decoded"), "fffa without remote id");

    /* Remote ID over BLE: FFFA, app code 0x0D, counter, Basic ID message. */
    uint8_t rid[31] = {30, 0x16, 0xfa, 0xff, 0x0d, 0x01, 0x02, 0x12};
    memcpy(rid + 8, "DRONE-SN-0001", 13);
    r = ble(rid, sizeof(rid), MAC_RANDOM, 1);
    CHECK(is_(&r, LK_CAT_DRONE, LK_CONF_STRONG, "Decoded Remote ID broadcast; identity self-reported") && r.remote_id,
          "ble remote id strong");
    CHECK(strcmp(r.drone_id, "DRONE-SN-0001") == 0, "remote id serial extracted");
    /* A UTM-assigned UUID (ID type 3) is shown as all 20 bytes in hex. */
    uint8_t rid_uuid[31] = {30, 0x16, 0xfa, 0xff, 0x0d, 0x01, 0x02, 0x32};
    for(int k = 0; k < 16; ++k) rid_uuid[8 + k] = (uint8_t)(0xa0 + k);
    r = ble(rid_uuid, sizeof(rid_uuid), MAC_RANDOM, 1);
    CHECK(r.remote_id && strcmp(r.drone_id, "A0A1A2A3A4A5A6A7A8A9AAABACADAEAF00000000") == 0, "uuid id in full hex");
    rid_uuid[7] = 0x42; /* ID type 4, specific session ID: 20 bytes */
    for(int k = 16; k < 20; ++k) rid_uuid[8 + k] = (uint8_t)(0xb0 + k);
    r = ble(rid_uuid, sizeof(rid_uuid), MAC_RANDOM, 1);
    CHECK(r.remote_id && strcmp(r.drone_id, "A0A1A2A3A4A5A6A7A8A9AAABACADAEAFC0C1C2C3") == 0, "session id in full hex");

    /* Address patterns. */
    const uint8_t research_local[6] = {0x82, 0x6b, 0xf2, 1, 2, 3};
    r = ble(empty, sizeof(empty), research_local, 0);
    CHECK(is_(&r, LK_CAT_FLOCK, LK_CONF_WEAK, "Local address research pattern; no vendor or camera identity"),
          "local flock research pattern");
    r = ble(empty, sizeof(empty), research_local, 1);
    CHECK(r.match.confidence == LK_CONF_NONE, "random 82:6B:F2 ignored");

    /* Public vendor OUI: Ring LLC 00:B4:63 carries its own vendor evidence. */
    const uint8_t ring_mac[6] = {0x00, 0xb4, 0x63, 1, 2, 3};
    r = ble(empty, sizeof(empty), ring_mac, 0);
    CHECK(is_(&r, LK_CAT_RING, LK_CONF_MEDIUM, "Ring LLC OUI; product/activity unverified"), "ring public OUI");
    r = ble(empty, sizeof(empty), ring_mac, 2);
    CHECK(is_(&r, LK_CAT_RING, LK_CONF_MEDIUM, NULL), "public identity address counts as public");
    r = ble(empty, sizeof(empty), ring_mac, 1);
    CHECK(r.match.confidence == LK_CONF_NONE, "random address never gets vendor");
    const uint8_t parrot[6] = {0x00, 0x12, 0x1c, 1, 2, 3};
    r = ble(empty, sizeof(empty), parrot, 0);
    CHECK(is_(&r, LK_CAT_DRONE, LK_CONF_WEAK, "Parrot / Parrot Sa; product unverified"),
          "single-vendor weak OUI names the vendor");

    /* Malformed advertisement: invalid, but bounded. */
    const uint8_t broken[] = {20, 0xff, 0x53, 0x0d};
    r = ble(broken, sizeof(broken), MAC_RANDOM, 1);
    CHECK(!r.payload_valid && r.match.confidence == LK_CONF_NONE, "broken AD rejected");
    const uint8_t fake[] = {5, 9, 0xff, 0xc8, 9, 'X'};
    r = ble(fake, sizeof(fake), MAC_RANDOM, 1);
    CHECK(r.match.confidence == LK_CONF_NONE, "manufacturer bytes inside a name are ignored");
    const uint8_t odd_then_name[] = {2, 0x03, 0x6b, 5, 0x09, 'B', 'u', 'd', 's'};
    r = ble(odd_then_name, sizeof(odd_then_name), MAC_RANDOM, 1);
    CHECK(!r.payload_valid && r.name[0] == '\0', "names after a malformed field are dropped");

    /* Scan-response segment is honoured. */
    lk_result_t rr = ble2(empty, sizeof(empty), smarttag, sizeof(smarttag), MAC_RANDOM, 1);
    CHECK(rr.match.category == LK_CAT_SMARTTAG, "scan response parsed");

    /* Unrelated device stays unclassified. */
    const uint8_t generic[] = {2, 0x01, 0x06, 5, 0x09, 'B', 'u', 'd', 's'};
    r = ble(generic, sizeof(generic), MAC_PLAIN, 0);
    CHECK(r.match.category == LK_CAT_NONE || r.match.confidence == LK_CONF_NONE, "generic device ignored");
}

/* Axon fields are found by a lenient walk, as in the reference's axon.h. */
static void test_axon_lenient(void)
{
    lk_result_t r;
    /* Odd-length UUID list, then the Axon company ID. */
    const uint8_t a[] = {2, 0x03, 0x6b, 3, 0xff, 0x4d, 0x03};
    r = ble(a, sizeof(a), MAC_RANDOM, 1);
    CHECK(!r.payload_valid && is_(&r, LK_CAT_AXON, LK_CONF_MEDIUM, "Axon/TASER manufacturer CID 034D; recording unknown"),
          "axon company after a malformed list");
    /* Short service data, then an FE6B list. */
    const uint8_t b[] = {2, 0x16, 0x00, 3, 0x03, 0x6b, 0xfe};
    r = ble(b, sizeof(b), MAC_RANDOM, 1);
    CHECK(!r.payload_valid && is_(&r, LK_CAT_AXON, LK_CONF_MEDIUM, "Axon service FC81/FE6B/FE6C; recording unknown"),
          "axon service after short service data");
    /* Odd UUID list, then the name "Axon Body 3". */
    uint8_t c[31] = {2, 0x03, 0x6b};
    const size_t cn = 3U + name_ad_(c + 3, "Axon Body 3");
    r = ble(c, cn, MAC_RANDOM, 1);
    CHECK(!r.payload_valid && is_(&r, LK_CAT_AXON, LK_CONF_WEAK, "Axon / AB2 / AB3 / AB4 advertised name match") &&
          r.name[0] == '\0', "axon name after a malformed list");
    /* Axon company in the advert, malformed scan response. */
    const uint8_t cid_ad[] = {3, 0xff, 0x4d, 0x03};
    const uint8_t bad_rsp[] = {2, 0x05, 0x01};
    r = ble2(cid_ad, sizeof(cid_ad), bad_rsp, sizeof(bad_rsp), MAC_RANDOM, 1);
    CHECK(!r.payload_valid && is_(&r, LK_CAT_AXON, LK_CONF_MEDIUM, NULL), "axon advert with a damaged scan response");
    /* A length overrun ends the segment: nothing after it is read. */
    const uint8_t overrun[] = {9, 0x09, 'X', 3, 0xff, 0x4d, 0x03};
    r = ble(overrun, sizeof(overrun), MAC_RANDOM, 1);
    CHECK(!r.payload_valid && r.match.confidence == LK_CONF_NONE, "no axon field read through an overrun");
    /* A public Ring address with a damaged payload and an Axon company ID:
     * Axon outranks Ring at the same grade. */
    const uint8_t ring_mac[6] = {0x00, 0xb4, 0x63, 1, 2, 3};
    r = ble(a, sizeof(a), ring_mac, 0);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_MEDIUM, NULL), "axon beats ring at equal grade");
    /* Address evidence applies to a malformed payload too (deliberate). */
    const uint8_t odd[] = {2, 0x03, 0x6b};
    r = ble(odd, sizeof(odd), ring_mac, 0);
    CHECK(!r.payload_valid && is_(&r, LK_CAT_RING, LK_CONF_MEDIUM, NULL), "vendor evidence on a malformed payload");
}

static void test_wifi(void)
{
    uint8_t f[512];
    lk_result_t r;

    const uint8_t ring_mac[6] = {0x00, 0xb4, 0x63, 1, 2, 3};
    size_t n = beacon(f, ring_mac, "HomeNet", NULL, 0);
    r = wifi(f, n);
    CHECK(is_(&r, LK_CAT_RING, LK_CONF_MEDIUM, "Ring LLC OUI; product/activity unverified") && r.channel == 6,
          "ring beacon");
    CHECK(strcmp(r.name, "HomeNet") == 0 && r.payload_valid, "beacon ssid");

    r = ssid_("Flock-A1B2C3");
    CHECK(is_(&r, LK_CAT_FLOCK, LK_CONF_WEAK, "Advertised Flock name"), "flock ssid weak");
    r = ssid_("Ring-1234");
    CHECK(is_(&r, LK_CAT_RING, LK_CONF_WEAK, "Ring-like name; spoofable"), "ring setup ssid");
    r = ssid_("Flipper-AP");
    CHECK(is_(&r, LK_CAT_FLIPPER, LK_CONF_WEAK, "Flipper name only; spoofable"), "flipper ssid");
    r = ssid_("Penguin-12");
    CHECK(is_(&r, LK_CAT_FLOCK, LK_CONF_WEAK, "Flock research name; camera unverified"), "penguin ssid");
    r = ssid_("AB3 Cam");
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_WEAK, "Axon / AB2 / AB3 / AB4 advertised name match"), "AB3 ssid");

    /* Axon transmitter on a data frame. */
    memset(f, 0, sizeof(f));
    f[0] = 0x08;
    const uint8_t axon_mac[6] = {0x00, 0x25, 0xdf, 9, 9, 9};
    memcpy(f + 10, axon_mac, 6);
    r = wifi(f, 40);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_MEDIUM, NULL), "axon data frame");

    /* Hikvision beacon. */
    const uint8_t hik[6] = {0x04, 0x03, 0x12, 1, 2, 3};
    n = beacon(f, hik, "cam", NULL, 0);
    r = wifi(f, n);
    CHECK(is_(&r, LK_CAT_CAMERA, LK_CONF_MEDIUM, "Hikvision OUI; product/activity unverified"), "hikvision beacon");

    /* Pentest address pattern. */
    const uint8_t pineapple_mac[6] = {0x02, 0xc0, 0xca, 1, 2, 3};
    n = beacon(f, pineapple_mac, "guest", NULL, 0);
    r = wifi(f, n);
    CHECK(is_(&r, LK_CAT_HACKTOOL, LK_CONF_WEAK, "Local pentest address pattern; easily changed or spoofed"),
          "pentest address pattern");

    /* Flock wildcard probe fingerprint from a Flock research OUI. */
    memset(f, 0, sizeof(f));
    f[0] = 0x40;
    const uint8_t flock_mac[6] = {0xb4, 0x1e, 0x52, 1, 2, 3};
    memcpy(f + 10, flock_mac, 6);
    size_t at = 24;
    const uint8_t ids[8] = {0, 2, 12, 127, 221, 45, 191, 221};
    for(int k = 0; k < 8; ++k)
    {
        f[at++] = ids[k];
        if(k == 0) { f[at++] = 0; continue; }
        if(k == 4) { const uint8_t v[7] = {0x50, 0x6f, 0x9a, 0x16, 3, 1, 3}; f[at++] = 7; memcpy(f + at, v, 7); at += 7; continue; }
        if(k == 7) { const uint8_t v[7] = {0x00, 0x50, 0xf2, 8, 0, 0, 0}; f[at++] = 7; memcpy(f + at, v, 7); at += 7; continue; }
        f[at++] = 1;
        f[at++] = 0;
    }
    r = wifi(f, at);
    CHECK(is_(&r, LK_CAT_FLOCK, LK_CONF_MEDIUM, "Flock OUI + wildcard probe IE fingerprint; spoofable"),
          "flock probe fingerprint");

    /* Pwnagotchi peer beacon. */
    const char *json = "{\"name\":\"pwny\",\"pwnd_tot\":3}";
    uint8_t vie[64] = {221, 0};
    vie[1] = (uint8_t)strlen(json);
    memcpy(vie + 2, json, strlen(json));
    const uint8_t pwn_mac[6] = {0xde, 0xad, 0xbe, 0xef, 0xde, 0xad};
    n = beacon(f, pwn_mac, "", vie, 2 + strlen(json));
    r = wifi(f, n);
    CHECK(is_(&r, LK_CAT_HACKTOOL, LK_CONF_STRONG, "Pwnagotchi peer name + counter fields; spoofable") &&
          strcmp(r.name, "pwny") == 0, "pwnagotchi");
    n = beacon(f, MAC_LOCAL, "", vie, 2 + strlen(json));
    r = wifi(f, n);
    CHECK(is_(&r, LK_CAT_HACKTOOL, LK_CONF_MEDIUM, NULL), "pwnagotchi from another address");

    /* Marauder OUI heuristic: beacons, probe responses and probe requests
     * from 00:13:37 with nothing stronger, as in both MIT sources. */
    const uint8_t marauder[6] = {0x00, 0x13, 0x37, 1, 2, 3};
    n = beacon(f, marauder, "net", NULL, 0);
    r = wifi(f, n);
    CHECK(is_(&r, LK_CAT_HACKTOOL, LK_CONF_WEAK, "Marauder OUI heuristic; Pager model unverified"), "marauder beacon");
    n = probe_req(f, marauder);
    r = wifi(f, n);
    CHECK(is_(&r, LK_CAT_HACKTOOL, LK_CONF_WEAK, "Marauder OUI heuristic; Pager model unverified"),
          "marauder probe request");
    memset(f, 0, 40);
    f[0] = 0x08;
    memcpy(f + 10, marauder, 6);
    r = wifi(f, 40);
    CHECK(r.match.confidence == LK_CONF_NONE, "marauder OUI on a data frame is not enough");

    /* Truncated IE: payload invalid, address evidence still applies. */
    n = beacon(f, ring_mac, "X", NULL, 0);
    f[n++] = 221;
    f[n++] = 50;
    r = wifi(f, n);
    CHECK(!r.payload_valid && r.match.category == LK_CAT_RING, "truncated beacon keeps vendor evidence");
}

static void test_wifi_security(void)
{
    uint8_t f[256];
    lk_result_t r;
    /* RSN: version, group cipher, 1 pairwise, 1 AKM, capabilities. */
    const uint8_t rsn_ok[] = {48, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
                              1, 0, 0x00, 0x0f, 0xac, 2, 0x0c, 0x00};
    size_t n = beacon(f, MAC_LOCAL, "Pineapple", rsn_ok, sizeof(rsn_ok));
    r = wifi(f, n);
    CHECK(r.payload_valid && is_(&r, LK_CAT_HACKTOOL, LK_CONF_WEAK, "Pineapple/Hak5 name; model unverified"),
          "valid RSN element accepted");
    const uint8_t rsn_short[] = {48, 4, 1, 0, 0x00, 0x0f};
    n = beacon(f, MAC_LOCAL, "Pineapple", rsn_short, sizeof(rsn_short));
    r = wifi(f, n);
    CHECK(!r.payload_valid && r.match.confidence == LK_CONF_NONE && r.name[0] == '\0', "short RSN element rejected");
    const uint8_t rsn_empty_list[] = {48, 14, 1, 0, 0x00, 0x0f, 0xac, 4, 0, 0, 1, 0, 0x00, 0x0f, 0xac, 2};
    n = beacon(f, MAC_LOCAL, "Pineapple", rsn_empty_list, sizeof(rsn_empty_list));
    r = wifi(f, n);
    CHECK(!r.payload_valid, "RSN with no pairwise cipher rejected");
    const uint8_t rsn_pmkid[] = {48, 38, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4,
                                 1, 0, 0x00, 0x0f, 0xac, 2, 0x0c, 0x00, 1, 0,
                                 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    n = beacon(f, MAC_LOCAL, "Pineapple", rsn_pmkid, sizeof(rsn_pmkid));
    r = wifi(f, n);
    CHECK(r.payload_valid, "RSN with one PMKID accepted");
    const uint8_t wpa_ok[] = {221, 22, 0x00, 0x50, 0xf2, 0x01, 1, 0, 0x00, 0x50, 0xf2, 2,
                              1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2};
    n = beacon(f, MAC_LOCAL, "Pineapple", wpa_ok, sizeof(wpa_ok));
    r = wifi(f, n);
    CHECK(r.payload_valid && r.match.category == LK_CAT_HACKTOOL, "valid WPA element accepted");
    const uint8_t wpa_bad[] = {221, 6, 0x00, 0x50, 0xf2, 0x01, 1, 0};
    n = beacon(f, MAC_LOCAL, "Pineapple", wpa_bad, sizeof(wpa_bad));
    r = wifi(f, n);
    CHECK(!r.payload_valid && r.match.confidence == LK_CONF_NONE, "short WPA element rejected");
    const uint8_t wpa_caps_pmkid[] = {221, 26, 0x00, 0x50, 0xf2, 0x01, 1, 0, 0x00, 0x50, 0xf2, 2,
                                      1, 0, 0x00, 0x50, 0xf2, 2, 1, 0, 0x00, 0x50, 0xf2, 2, 0, 0, 0, 0};
    n = beacon(f, MAC_LOCAL, "Pineapple", wpa_caps_pmkid, sizeof(wpa_caps_pmkid));
    r = wifi(f, n);
    CHECK(!r.payload_valid, "WPA element cannot carry PMKIDs");

    /* Deauthentication / disassociation frames need their reason code. */
    const uint8_t ring_mac[6] = {0x00, 0xb4, 0x63, 1, 2, 3};
    memset(f, 0, 32);
    f[0] = 0xc0;
    memcpy(f + 10, ring_mac, 6);
    r = wifi(f, 24);
    CHECK(!r.payload_valid && r.match.category == LK_CAT_RING, "short deauth invalid, vendor evidence kept");
    r = wifi(f, 26);
    CHECK(r.payload_valid, "deauth with a reason code valid");
    f[0] = 0xa0;
    r = wifi(f, 25);
    CHECK(!r.payload_valid, "short disassociation invalid");

    /* Axon SSIDs are found past an oversize SSID or a broken RSN element. */
    uint8_t ext[64];
    size_t e = 0;
    ext[e++] = 0;
    ext[e++] = 9;
    memcpy(ext + e, "Axon Body", 9);
    e += 9;
    ext[e++] = 48;
    ext[e++] = 2;
    ext[e++] = 1;
    ext[e++] = 0;
    n = beacon(f, MAC_LOCAL, "home", ext, e);
    r = wifi(f, n);
    CHECK(!r.payload_valid && is_(&r, LK_CAT_AXON, LK_CONF_WEAK, "Axon / AB2 / AB3 / AB4 advertised name match"),
          "axon ssid next to a broken RSN element");
    memset(f, 0, 64);
    f[0] = 0x80;
    memcpy(f + 10, MAC_LOCAL, 6);
    n = 36;
    f[n++] = 0;
    f[n++] = 33;
    memset(f + n, 'x', 33);
    n += 33;
    f[n++] = 0;
    f[n++] = 4;
    memcpy(f + n, "axon", 4);
    n += 4;
    r = wifi(f, n);
    CHECK(!r.payload_valid && is_(&r, LK_CAT_AXON, LK_CONF_WEAK, NULL), "axon ssid after an oversize ssid");
    /* A probe request's SSID names the network it looks for, not the sender. */
    n = probe_req(f, MAC_LOCAL);
    f[25] = 4;
    memcpy(f + 26, "axon", 4);
    f[30] = 1;
    f[31] = 1;
    f[32] = 0x82;
    r = wifi(f, 33);
    CHECK(r.payload_valid && r.match.confidence == LK_CONF_NONE, "probe request ssid is not the sender's name");
}

/* Remote ID in Wi-Fi beacons (vendor IE) and NAN service discovery frames. */
static size_t basic_id_(uint8_t *m, const char *serial)
{
    memset(m, 0, 25);
    m[0] = 0x02;
    m[1] = 0x12;
    memcpy(m + 2, serial, strlen(serial));
    return 25;
}

static size_t location_(uint8_t *m)
{
    memset(m, 0, 25);
    m[0] = 0x12;
    return 25;
}

static void test_remote_id(void)
{
    uint8_t f[512];
    uint8_t ie[300];
    lk_result_t r;

    /* Single message in a beacon vendor IE. */
    size_t e = 0;
    ie[e++] = 221;
    ie[e++] = 30;
    ie[e++] = 0xfa; ie[e++] = 0x0b; ie[e++] = 0xbc; ie[e++] = 0x0d; ie[e++] = 0x07;
    e += basic_id_(ie + e, "SKY-123");
    size_t n = beacon(f, MAC_LOCAL, "DRONE", ie, e);
    r = wifi(f, n);
    CHECK(is_(&r, LK_CAT_DRONE, LK_CONF_STRONG, "Decoded Remote ID broadcast; identity self-reported") && r.remote_id &&
          strcmp(r.drone_id, "SKY-123") == 0, "wifi remote id");

    /* Message pack: Basic ID + Location. */
    e = 0;
    ie[e++] = 221;
    ie[e++] = (uint8_t)(5 + 3 + 2 * 25);
    ie[e++] = 0xfa; ie[e++] = 0x0b; ie[e++] = 0xbc; ie[e++] = 0x0d; ie[e++] = 0x08;
    ie[e++] = 0xf2; ie[e++] = 25; ie[e++] = 2;
    e += basic_id_(ie + e, "PACK-0001");
    e += location_(ie + e);
    n = beacon(f, MAC_LOCAL, "DRONE", ie, e);
    r = wifi(f, n);
    CHECK(r.remote_id && strcmp(r.drone_id, "PACK-0001") == 0, "message pack beacon");
    /* A pack whose size byte is wrong is not decoded. */
    ie[8] = 24;
    n = beacon(f, MAC_LOCAL, "DRONE", ie, e);
    r = wifi(f, n);
    CHECK(!r.remote_id && r.drone_id[0] == '\0', "bad pack rejected");

    /* Two Remote ID IEs: Basic ID, then Location. The serial stays. */
    e = 0;
    ie[e++] = 221; ie[e++] = 30;
    ie[e++] = 0xfa; ie[e++] = 0x0b; ie[e++] = 0xbc; ie[e++] = 0x0d; ie[e++] = 0x01;
    e += basic_id_(ie + e, "SN-REAL-0001");
    ie[e++] = 221; ie[e++] = 30;
    ie[e++] = 0xfa; ie[e++] = 0x0b; ie[e++] = 0xbc; ie[e++] = 0x0d; ie[e++] = 0x02;
    e += location_(ie + e);
    n = beacon(f, MAC_LOCAL, "DRONE-AP", ie, e);
    r = wifi(f, n);
    CHECK(r.remote_id && strcmp(r.drone_id, "SN-REAL-0001") == 0, "basic id survives a later location IE");
    /* Basic ID, then a malformed Remote ID IE: still the first serial. */
    ie[e - 25] = 0x72; /* message type 7: not a valid message */
    n = beacon(f, MAC_LOCAL, "DRONE-AP", ie, e);
    r = wifi(f, n);
    CHECK(r.remote_id && strcmp(r.drone_id, "SN-REAL-0001") == 0, "basic id survives a later bad IE");
    /* Two Basic IDs: the first one is shown. */
    e = 0;
    ie[e++] = 221; ie[e++] = 30;
    ie[e++] = 0xfa; ie[e++] = 0x0b; ie[e++] = 0xbc; ie[e++] = 0x0d; ie[e++] = 0x01;
    e += basic_id_(ie + e, "FIRST");
    ie[e++] = 221; ie[e++] = 30;
    ie[e++] = 0xfa; ie[e++] = 0x0b; ie[e++] = 0xbc; ie[e++] = 0x0d; ie[e++] = 0x02;
    e += basic_id_(ie + e, "SECOND");
    n = beacon(f, MAC_LOCAL, "DRONE-AP", ie, e);
    r = wifi(f, n);
    CHECK(r.remote_id && strcmp(r.drone_id, "FIRST") == 0, "first basic id kept");

    /* NAN service discovery frame: public action, NAN OUI, SDA with ODID. */
    memset(f, 0, sizeof(f));
    f[0] = 0xd0;
    memset(f + 4, 0xff, 6);
    memcpy(f + 10, MAC_LOCAL, 6);
    n = 24;
    const uint8_t nan_hdr[6] = {4, 9, 0x50, 0x6f, 0x9a, 0x13};
    memcpy(f + n, nan_hdr, 6);
    n += 6;
    const size_t sda_at = n;
    f[n++] = 3;
    f[n++] = 10 + 26;
    f[n++] = 0;
    const uint8_t service[6] = {0x88, 0x69, 0x19, 0x9d, 0x92, 0x09};
    memcpy(f + n, service, 6);
    n += 6;
    f[n++] = 1;     /* instance */
    f[n++] = 0;     /* requestor */
    f[n++] = 0x10;  /* service control: publish */
    f[n++] = 26;    /* service info length */
    f[n++] = 0x05;  /* message counter */
    n += basic_id_(f + n, "NAN-77");
    r = wifi(f, n);
    CHECK(is_(&r, LK_CAT_DRONE, LK_CONF_STRONG, NULL) && strcmp(r.drone_id, "NAN-77") == 0, "nan remote id");
    /* A second, malformed descriptor rejects the whole frame. */
    const size_t good = n;
    f[n++] = 3;
    f[n++] = 11;
    f[n++] = 0;
    memcpy(f + n, service, 6);
    n += 6;
    f[n++] = 1;
    f[n++] = 0;
    f[n++] = 0x10;
    f[n++] = 9; /* != len - 10 */
    f[n++] = 0;
    r = wifi(f, n);
    CHECK(!r.remote_id && r.drone_id[0] == '\0' && r.match.confidence == LK_CONF_NONE, "bad nan descriptor rejects frame");
    /* Protected action frames are not decoded. */
    f[1] = 0x40;
    r = wifi(f, good);
    CHECK(!r.remote_id, "protected nan frame ignored");
    f[1] = 0;
    f[sda_at + 1] = 200; /* attribute longer than the frame */
    r = wifi(f, good);
    CHECK(!r.remote_id, "nan attribute overrun rejected");
}

static void test_names(void)
{
    struct { const char *name; uint8_t category; const char *evidence; } names[] = {
        {"FS-1A2B3C",     LK_CAT_FLOCK,    "Flock/battery name match; names are spoofable"},
        {"0123456789",    LK_CAT_FLOCK,    "Flock/battery name match; names are spoofable"},
        {"FS Ext Battery", LK_CAT_FLOCK,   "Flock/battery name match; names are spoofable"},
        {"Flipper Zero",  LK_CAT_FLIPPER,  "Flipper name match; names are spoofable"},
        {"Biscuit",       LK_CAT_HACKTOOL, "Biscuit name; Pro/Ultra model unverified"},
        {"My SmartTag",   LK_CAT_SMARTTAG, "SmartTag advertised name only"},
        {"AirTag",        LK_CAT_AIRTAG,   "AirTag advertised name only"},
        {"pwnagotchi",    LK_CAT_HACKTOOL, "Pwnagotchi name; spoofable"},
        {"Pineapple",     LK_CAT_HACKTOOL, "Pineapple/Hak5 name; model unverified"},
        {"nyanbox",       LK_CAT_HACKTOOL, "Nyanbox advertised name only"},
        {"HaleHound",     LK_CAT_HACKTOOL, "HaleHound advertised name only"},
        {"Raven",         LK_CAT_RAVEN,    "Raven name; service not observed"},
        {"Ring Doorbell", LK_CAT_RING,     "Ring-like name; spoofable"},
        {"pwned-box",     LK_CAT_HACKTOOL, "pwned SSID/name prefix; hardware unverified"},
        {"Deauther",      LK_CAT_HACKTOOL, "Deauther-style name; hardware unverified"},
        {"HC-05",         LK_CAT_SKIMMER,  "Generic serial module; skimming not established"},
        {"Spectacles",    LK_CAT_GLASSES,  "Advertised camera-glasses name"},
    };
    for(size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
    {
        lk_result_t r = ble_name_(names[i].name, MAC_RANDOM, 1);
        if(!is_(&r, names[i].category, LK_CONF_WEAK, names[i].evidence))
            printf("  name '%s' gave %s / %s\n", names[i].name, lk_category_key(r.match.category), r.match.evidence);
        CHECK(is_(&r, names[i].category, LK_CONF_WEAK, names[i].evidence), "name rule");
    }
    /* Detector dashboards are named, never alerted. */
    lk_result_t r = ble_name_("Flock Noir", MAC_RANDOM, 1);
    CHECK(r.match.confidence == LK_CONF_NONE && strcmp(r.match.evidence, "detector dashboard, not a camera") == 0,
          "flock noir dashboard");
    r = ssid_("Dragon Detector");
    CHECK(r.match.confidence == LK_CONF_NONE, "dragon detector dashboard");
}

static void test_rules(void)
{
    lk_rule_t rules[6];
    CHECK(lk_rule_parse_line("# comment", &rules[0]) == 0, "comment skipped");
    CHECK(lk_rule_parse_line("; comment", &rules[0]) == 0, "semicolon comment skipped");
    CHECK(lk_rule_parse_line("kind,value,category,label", &rules[0]) == 0, "header skipped");
    CHECK(lk_rule_parse_line("oui,AA:BB:CC,FLOCK,My camera", &rules[0]) == 1, "oui rule");
    CHECK(lk_rule_parse_line("mac,11-22-33-44-55-66,WATCH", &rules[1]) == 1, "mac rule");
    CHECK(lk_rule_parse_line("name,Sneaky,AIRTAG,Sneaky tag", &rules[2]) == 1, "name rule");
    CHECK(lk_rule_parse_line("company,0x1234,WATCH,Test CID", &rules[3]) == 1, "company rule");
    CHECK(lk_rule_parse_line("ssid,CorpCam,CAMERA", &rules[4]) == 1, "ssid rule");
    CHECK(lk_rule_parse_line("uuid16,FD99,WATCH", &rules[5]) == 1, "uuid rule");
    lk_rule_t bad;
    CHECK(lk_rule_parse_line("oui,ZZ:BB:CC,FLOCK", &bad) == -1, "bad hex rejected");
    CHECK(lk_rule_parse_line("oui,AA:BB:CC,NOPE", &bad) == -1, "bad category rejected");
    CHECK(lk_rule_parse_line("mac,AA:BB:CC,WATCH", &bad) == -1, "short mac rejected");
    CHECK(lk_rule_parse_line("oui,AA:BB:CC,FLOCK # note", &bad) == -1, "comment after a rule is not allowed");
    lk_rules_set(rules, 6);

    lk_result_t r;
    const uint8_t mac1[6] = {0xaa, 0xbb, 0xcc, 1, 2, 3};
    const uint8_t empty[] = {2, 0x01, 0x06};
    r = ble(empty, sizeof(empty), mac1, 1);
    CHECK(is_(&r, LK_CAT_FLOCK, LK_CONF_MEDIUM, "My camera"), "oui rule matches");
    const uint8_t mac2[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    r = ble(empty, sizeof(empty), mac2, 1);
    CHECK(r.match.category == LK_CAT_WATCH, "mac rule matches");
    const uint8_t named[] = {7, 0x09, 's', 'n', 'e', 'a', 'k', 'y'};
    r = ble(named, sizeof(named), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_AIRTAG, "name rule case-insensitive");
    const uint8_t cid[] = {3, 0xff, 0x34, 0x12};
    r = ble(cid, sizeof(cid), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_WATCH, "company rule matches");
    const uint8_t uuid[] = {3, 0x03, 0x99, 0xfd};
    r = ble(uuid, sizeof(uuid), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_WATCH, "uuid rule matches");
    uint8_t f[128];
    size_t n = beacon(f, MAC_LOCAL, "xxCORPCAMxx", NULL, 0);
    r = wifi(f, n);
    CHECK(r.match.category == LK_CAT_CAMERA, "ssid rule matches");
    /* A strong built-in match is never replaced by a rule. */
    const uint8_t strong_axon[] = {3, 0xff, 0x4d, 0x03, 3, 0x03, 0x81, 0xfc};
    r = ble(strong_axon, sizeof(strong_axon), mac1, 1);
    CHECK(is_(&r, LK_CAT_AXON, LK_CONF_STRONG, NULL), "rules never replace a strong match");
    lk_rules_set(NULL, 0);
    r = ble(empty, sizeof(empty), mac2, 1);
    CHECK(r.match.confidence == LK_CONF_NONE, "rules cleared");

    /* UTF-8 rule text matches the name as LOOKOUT sees it (bytes -> '?'). */
    lk_rule_t utf[1];
    CHECK(lk_rule_parse_line("name,Caf\xc3\xa9 Cam,WATCH", &utf[0]) == 1 && strcmp(utf[0].text, "Caf?? Cam") == 0 &&
          strcmp(utf[0].label, "Caf?? Cam") == 0, "utf-8 rule text mapped");
    lk_rules_set(utf, 1);
    const uint8_t cafe[] = {10, 0x09, 'C', 'a', 'f', 0xc3, 0xa9, ' ', 'C', 'a', 'm'};
    r = ble(cafe, sizeof(cafe), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_WATCH, "utf-8 name rule matches");
    lk_rules_set(NULL, 0);

    /* A UTF-8 byte-order mark in front of the first line is skipped. */
    CHECK(lk_rule_parse_line("\xef\xbb\xbf# comment", &bad) == 0, "bom before a comment");
    CHECK(lk_rule_parse_line("\xef\xbb\xbfkind,value,category,label", &bad) == 0, "bom before the header");
    CHECK(lk_rule_parse_line("\xef\xbb\xbfoui,AA:BB:CC,FLOCK", &bad) == 1 && bad.kind == LK_RULE_OUI, "bom before a rule");
    char longest[3 + LK_RULE_LINE_MAX + 1];
    memcpy(longest, "\xef\xbb\xbf", 3);
    memset(longest + 3, ' ', LK_RULE_LINE_MAX);
    memcpy(longest + 3, "name,x,WATCH,", 13);
    longest[3 + LK_RULE_LINE_MAX] = '\0';
    CHECK(lk_rule_parse_line(longest, &bad) == 1, "bom does not count toward the line limit");
    CHECK(lk_rule_parse_line(longest + 3, &bad) == 1, "127 characters accepted");
    char too_long[LK_RULE_LINE_MAX + 2];
    memset(too_long, ' ', sizeof(too_long) - 1U);
    memcpy(too_long, "name,x,WATCH,", 13);
    too_long[sizeof(too_long) - 1U] = '\0';
    CHECK(lk_rule_parse_line(too_long, &bad) == -1, "128 characters rejected");

    /* Every UUID and company ID of a full advert + scan response is offered
     * to the watch list (14 + 14 UUIDs, 7 + 7 company fields). */
    uint8_t adv[31], rsp[31];
    adv[0] = 29;
    adv[1] = 0x03;
    rsp[0] = 29;
    rsp[1] = 0x03;
    for(int k = 0; k < 14; ++k)
    {
        adv[2 + 2 * k] = (uint8_t)(0x01 + k);
        adv[3 + 2 * k] = 0xaa;
        rsp[2 + 2 * k] = (uint8_t)(0x01 + k);
        rsp[3 + 2 * k] = 0xab;
    }
    lk_rule_t ids[3];
    CHECK(lk_rule_parse_line("uuid16,AA0E,WATCH,14th", &ids[0]) == 1, "uuid rule 14");
    CHECK(lk_rule_parse_line("uuid16,AB0E,WATCH,28th", &ids[1]) == 1, "uuid rule 28");
    CHECK(lk_rule_parse_line("company,C00E,WATCH,14th company", &ids[2]) == 1, "company rule 14");
    lk_rules_set(&ids[0], 1);
    r = ble2(adv, 30, rsp, 30, MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_WATCH, "14th advert uuid offered to the rules");
    lk_rules_set(&ids[1], 1);
    r = ble2(adv, 30, rsp, 30, MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_WATCH, "14th scan-response uuid offered to the rules");
    for(int k = 0; k < 7; ++k)
    {
        adv[4 * k] = 3;
        adv[4 * k + 1] = 0xff;
        adv[4 * k + 2] = (uint8_t)(0x01 + k);
        adv[4 * k + 3] = 0xc0;
        rsp[4 * k] = 3;
        rsp[4 * k + 1] = 0xff;
        rsp[4 * k + 2] = (uint8_t)(0x08 + k);
        rsp[4 * k + 3] = 0xc0;
    }
    lk_rules_set(&ids[2], 1);
    r = ble2(adv, 28, rsp, 28, MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_WATCH, "14th company offered to the rules");
    lk_rules_set(NULL, 0);
}

static void test_vendor_table(void)
{
    const size_t rows = sizeof(s_lk_vendor_prefixes) / sizeof(s_lk_vendor_prefixes[0]);
    size_t ok = 0;
    for(size_t i = 0; i < rows; ++i)
    {
        const lk_vendor_prefix_t *v = &s_lk_vendor_prefixes[i];
        const uint8_t mac[6] = {v->prefix[0], v->prefix[1], v->prefix[2], 0x10, 0x20, 0x30};
        const lk_match_t none = {LK_CAT_NONE, LK_CONF_NONE, "none"};
        const lk_match_t m = lk_address_hint(mac, true, none);
        const bool sorted = i == 0 || memcmp(s_lk_vendor_prefixes[i - 1].prefix, v->prefix, 3) < 0;
        if(sorted && v->evidence < sizeof(s_lk_vendor_evidence) / sizeof(s_lk_vendor_evidence[0]) &&
           m.category == v->category && m.confidence == v->confidence &&
           strcmp(m.evidence, s_lk_vendor_evidence[v->evidence]) == 0 &&
           lk_address_hint(mac, false, none).confidence == LK_CONF_NONE)
            ++ok;
        else
            printf("  vendor row %02X:%02X:%02X wrong\n", v->prefix[0], v->prefix[1], v->prefix[2]);
    }
    CHECK(rows == 201U && ok == rows, "every vendor row looks up with its own evidence");
    /* Unregistered neighbours and multicast addresses get nothing. */
    const lk_match_t none = {LK_CAT_NONE, LK_CONF_NONE, "none"};
    const uint8_t miss[6] = {0x00, 0xb4, 0x64, 1, 2, 3};
    CHECK(lk_address_hint(miss, true, none).confidence == LK_CONF_NONE, "neighbour prefix not matched");
    const uint8_t multicast[6] = {0x01, 0xb4, 0x63, 1, 2, 3};
    CHECK(lk_address_hint(multicast, true, none).confidence == LK_CONF_NONE, "multicast address ignored");
    /* A medium match is never replaced by address evidence. */
    const lk_match_t medium = {LK_CAT_TILE, LK_CONF_MEDIUM, "tile"};
    const uint8_t ring_mac[6] = {0x00, 0xb4, 0x63, 1, 2, 3};
    CHECK(lk_address_hint(ring_mac, true, medium).category == LK_CAT_TILE, "address evidence never replaces medium");
}

static void test_meta(void)
{
    uint8_t c;
    for(uint8_t i = 0; i < LK_CAT_COUNT; ++i)
    {
        CHECK(lk_category_parse(lk_category_key(i), &c) && c == i, "category key round trip");
        CHECK(strlen(lk_category_label(i)) <= 10U, "label fits");
    }
    CHECK(lk_category_parse("flock", &c) && c == LK_CAT_FLOCK, "case-insensitive key");
}

static bool bounded_(const lk_result_t *r)
{
    return memchr(r->name, '\0', sizeof(r->name)) != NULL && memchr(r->drone_id, '\0', sizeof(r->drone_id)) != NULL &&
           r->match.evidence != NULL;
}

static void test_fuzz(void)
{
    uint32_t rng = 0xabc123u;
    uint8_t buf[300];
    unsigned valid = 0;
    unsigned bad = 0;
    for(int i = 0; i < 200000; ++i)
    {
        for(size_t k = 0; k < sizeof(buf); ++k)
        {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            buf[k] = (uint8_t)rng;
        }
        const size_t n = rng % sizeof(buf);
        lk_result_t rw;
        lk_result_t rb;
        memset(&rw, 0x5a, sizeof(rw));
        memset(&rb, 0x5a, sizeof(rb));
        valid += lk_classify_wifi(buf, n, &rw);
        if(!bounded_(&rw)) ++bad;
        const size_t a = n > 31 ? 31 : n;
        valid += lk_classify_ble(buf, a, buf + a, (n - a) > 31 ? 31 : n - a, buf, buf[0] & 3, &rb);
        if(!bounded_(&rb)) ++bad;
    }
    CHECK(bad == 0U, "fuzz: every Wi-Fi and BLE result is terminated");
    printf("fuzz: %u classified of 400000 random inputs\n", valid);
}

/* Every lk_m_() evidence literal in the classifier must have come out of a
 * fixture above, except these, which a stronger rule always replaces:
 * - a BLE name containing "axon"/"bodyworn" also sets the Axon name signal,
 *   whose grade (same family and confidence) replaces the name rule's text;
 * - an advertised AB2/AB3/AB4/axon name, likewise;
 * - the Axon company/service composite text is replaced by the Axon signal
 *   grade, which the same fields always produce;
 * - every Flock research OUI is also a vendor-table row, which answers first.
 * They mirror the reference's rule order and are kept for parity. */
static const char *const s_shadowed[] = {
    "Axon name match; names are spoofable",
    "Body-camera-like advertised name",
    "Axon/TASER company or member service ID; recording unknown",
    "Flock research OUI; shared chip vendor possible",
};

static bool seen_text_(const char *text)
{
    for(size_t i = 0; i < s_seen_count; ++i)
    {
        if(strcmp(s_seen[i], text) == 0) return true;
    }
    return false;
}

static void test_coverage(void)
{
    char path[1024];
    const char *self = __FILE__;
    const char *cut = strstr(self, "tests/host/");
    if(cut == NULL) cut = strstr(self, "tests\\host\\");
    const int prefix = cut != NULL ? (int)(cut - self) : 0;
    snprintf(path, sizeof(path), "%.*sapplications/poom_lookout/src/poom_lookout_sig.c", prefix, self);
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL, "classifier source readable");
    if(f == NULL) return;
    static char src[262144];
    const size_t n = fread(src, 1, sizeof(src) - 1U, f);
    fclose(f);
    src[n] = '\0';
    unsigned literals = 0, missing = 0, shadowed_found = 0;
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
        ++literals;
        bool shadow = false;
        for(size_t i = 0; i < sizeof(s_shadowed) / sizeof(s_shadowed[0]); ++i)
        {
            if(strcmp(ev, s_shadowed[i]) == 0) shadow = true;
        }
        if(shadow)
        {
            ++shadowed_found;
            CHECK(!seen_text_(ev), "a shadowed outcome is really never reported");
            continue;
        }
        if(!seen_text_(ev))
        {
            printf("  no fixture reports: %s\n", ev);
            ++missing;
        }
    }
    CHECK(literals >= 60U, "classifier outcomes found");
    CHECK(shadowed_found == sizeof(s_shadowed) / sizeof(s_shadowed[0]), "every shadowed outcome exists");
    CHECK(missing == 0U, "every classifier outcome has a fixture");
    for(size_t i = 0; i < sizeof(s_lk_vendor_evidence) / sizeof(s_lk_vendor_evidence[0]); ++i)
    {
        size_t uses = 0;
        for(size_t k = 0; k < sizeof(s_lk_vendor_prefixes) / sizeof(s_lk_vendor_prefixes[0]); ++k)
            uses += s_lk_vendor_prefixes[k].evidence == i;
        CHECK(uses > 0U, "every vendor evidence text is used");
    }
}

int main(void)
{
    test_ble();
    test_axon_lenient();
    test_wifi();
    test_wifi_security();
    test_remote_id();
    test_names();
    test_rules();
    test_vendor_table();
    test_meta();
    test_fuzz();
    test_coverage();
    printf("%d checks passed, %d failed\n", s_pass, s_fail);
    return s_fail == 0 ? 0 : 1;
}
