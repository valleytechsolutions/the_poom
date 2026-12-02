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
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "poom_lookout_sig.h"

static int s_fail;
static int s_pass;

#define CHECK(cond, msg)                                                         \
    do {                                                                         \
        if(cond) { ++s_pass; }                                                   \
        else { ++s_fail; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg); }   \
    } while(0)

static const uint8_t MAC_RANDOM[6] = {0xC2, 0x11, 0x22, 0x33, 0x44, 0x55};
static const uint8_t MAC_PLAIN[6] = {0x5C, 0xF3, 0x70, 0x11, 0x22, 0x33};

static lk_result_t ble(const uint8_t *adv, size_t n, const uint8_t *mac, uint8_t type)
{
    lk_result_t r;
    (void)lk_classify_ble(adv, n, NULL, 0, mac, type, &r);
    return r;
}

static void test_ble(void)
{
    lk_result_t r;

    /* Axon: manufacturer 0x034D + service 0xFC81 -> strong. */
    const uint8_t axon[] = {3, 0xff, 0x4d, 0x03, 3, 0x03, 0x81, 0xfc};
    r = ble(axon, sizeof(axon), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_AXON && r.match.confidence == LK_CONF_STRONG, "axon company+service strong");

    const uint8_t axon_cid[] = {3, 0xff, 0x4d, 0x03};
    r = ble(axon_cid, sizeof(axon_cid), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_AXON && r.match.confidence == LK_CONF_MEDIUM, "axon company medium");

    const uint8_t axon_mac[6] = {0x00, 0x25, 0xdf, 1, 2, 3};
    const uint8_t empty[] = {2, 0x01, 0x06};
    r = ble(empty, sizeof(empty), axon_mac, 0);
    CHECK(r.match.category == LK_CAT_AXON && r.match.confidence == LK_CONF_MEDIUM, "axon public OUI medium");
    r = ble(empty, sizeof(empty), axon_mac, 1);
    CHECK(r.match.category == LK_CAT_AXON && r.match.confidence == LK_CONF_WEAK, "axon random OUI weak");

    /* AXEOFF partial 128-bit UUID compatibility. */
    uint8_t axon128[18] = {17, 0x07};
    memset(axon128 + 2, 0x11, 16);
    axon128[2 + 12] = 0x6b;
    axon128[2 + 13] = 0xfe;
    r = ble(axon128, sizeof(axon128), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_AXON && r.match.confidence == LK_CONF_WEAK, "axon partial uuid weak");

    const uint8_t bwc[] = {12, 0xff, 0x99, 0x09, 'B', 'W', 'C', 'D', 'E', 'V', 'I', 'C', 'E'};
    r = ble(bwc, sizeof(bwc), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_AXON && r.match.confidence == LK_CONF_MEDIUM, "BWCDEVICE marker");

    /* Meta glasses composite. */
    const uint8_t meta[] = {3, 0xff, 0x53, 0x0d, 3, 0x03, 0x5f, 0xfd};
    r = ble(meta, sizeof(meta), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_GLASSES && r.match.confidence == LK_CONF_MEDIUM, "meta composite");
    const uint8_t lux[] = {3, 0xff, 0x53, 0x0d};
    r = ble(lux, sizeof(lux), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_GLASSES && r.match.confidence == LK_CONF_WEAK, "luxottica only weak");
    const uint8_t rayban[] = {8, 0x09, 'R', 'a', 'y', '-', 'B', 'a', 'n'};
    r = ble(rayban, sizeof(rayban), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_GLASSES && strcmp(r.name, "Ray-Ban") == 0, "ray-ban name");

    /* AirTag / Find My: Apple 0x004C type 0x12 length 0x19, full payload. */
    uint8_t findmy[31] = {30, 0xff, 0x4c, 0x00, 0x12, 0x19};
    r = ble(findmy, sizeof(findmy), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_AIRTAG && r.match.confidence == LK_CONF_MEDIUM, "find my medium");
    const uint8_t findmy_short[] = {6, 0xff, 0x4c, 0x00, 0x12, 0x02, 0x00};
    r = ble(findmy_short, sizeof(findmy_short), MAC_RANDOM, 1);
    CHECK(r.match.confidence == LK_CONF_NONE, "short apple 0x12 not a tracker");

    const uint8_t smarttag[] = {3, 0x03, 0x5a, 0xfd};
    r = ble(smarttag, sizeof(smarttag), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_SMARTTAG, "smarttag FD5A");

    const uint8_t tile[] = {3, 0x03, 0xed, 0xfe};
    r = ble(tile, sizeof(tile), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_TILE, "tile FEED");

    uint8_t google[3 + 21 + 1] = {24, 0x16, 0xaa, 0xfe, 0x40};
    r = ble(google, sizeof(google), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_GOOGLE && r.match.confidence == LK_CONF_STRONG, "find hub EID strong");
    const uint8_t eddystone[] = {6, 0x16, 0xaa, 0xfe, 0x10, 0x00, 0x00};
    r = ble(eddystone, sizeof(eddystone), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_GOOGLE && r.match.confidence == LK_CONF_WEAK, "plain eddystone weak");

    /* Flock accessory 128-bit service. */
    const uint8_t flock[] = {17, 0x07, 0x6f, 0x2e, 0x17, 0xdf, 0x14, 0x18, 0xe5, 0x9f,
                             0xa8, 0x46, 0x32, 0x95, 0x38, 0xbb, 0xcc, 0xe8};
    r = ble(flock, sizeof(flock), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_FLOCK && r.match.confidence == LK_CONF_STRONG, "flock service strong");
    const uint8_t penguin[] = {19, 0x09, 'P', 'e', 'n', 'g', 'u', 'i', 'n', '-', '1', '2', '3', '4', '5', '6', '7', '8', '9', '0',
                               3, 0xff, 0xc8, 0x09};
    r = ble(penguin, sizeof(penguin), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_FLOCK && r.match.confidence == LK_CONF_MEDIUM, "penguin + xuntong");

    /* Flipper. */
    const uint8_t flipper[] = {3, 0x03, 0x82, 0x30, 3, 0x19, 0x00, 0x86};
    r = ble(flipper, sizeof(flipper), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_FLIPPER && r.match.confidence == LK_CONF_MEDIUM, "flipper + appearance");

    /* iBeacon. */
    uint8_t ibeacon[27] = {26, 0xff, 0x4c, 0x00, 0x02, 0x15};
    r = ble(ibeacon, sizeof(ibeacon), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_IBEACON && r.match.confidence == LK_CONF_STRONG, "ibeacon");

    /* Raven: all five services -> strong. */
    const uint8_t raven[] = {11, 0x03, 0x00, 0x31, 0x00, 0x32, 0x00, 0x33, 0x00, 0x34, 0x00, 0x35};
    r = ble(raven, sizeof(raven), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_RAVEN && r.match.confidence == LK_CONF_STRONG, "raven strong");

    /* Remote ID over BLE: FFFA, app code 0x0D, counter, Basic ID message. */
    uint8_t rid[31] = {30, 0x16, 0xfa, 0xff, 0x0d, 0x01, 0x02, 0x12};
    memcpy(rid + 8, "DRONE-SN-0001", 13);
    r = ble(rid, sizeof(rid), MAC_RANDOM, 1);
    CHECK(r.match.category == LK_CAT_DRONE && r.match.confidence == LK_CONF_STRONG && r.remote_id,
          "ble remote id strong");
    CHECK(strcmp(r.drone_id, "DRONE-SN-0001") == 0, "remote id serial extracted");

    /* Public vendor OUI: Ring LLC 00:B4:63. */
    const uint8_t ring_mac[6] = {0x00, 0xb4, 0x63, 1, 2, 3};
    r = ble(empty, sizeof(empty), ring_mac, 0);
    CHECK(r.match.category == LK_CAT_RING && r.match.confidence == LK_CONF_MEDIUM, "ring public OUI");
    r = ble(empty, sizeof(empty), ring_mac, 1);
    CHECK(r.match.confidence == LK_CONF_NONE, "random address never gets vendor");
    CHECK(lk_vendor_name(ring_mac) != NULL && strcmp(lk_vendor_name(ring_mac), "Ring LLC") == 0, "vendor name");

    /* Malformed advertisement: invalid, but bounded. */
    const uint8_t broken[] = {20, 0xff, 0x53, 0x0d};
    r = ble(broken, sizeof(broken), MAC_RANDOM, 1);
    CHECK(!r.payload_valid && r.match.confidence == LK_CONF_NONE, "broken AD rejected");
    const uint8_t fake[] = {5, 9, 0xff, 0xc8, 9, 'X'};
    r = ble(fake, sizeof(fake), MAC_RANDOM, 1);
    CHECK(r.match.confidence == LK_CONF_NONE, "manufacturer bytes inside a name are ignored");

    /* Scan-response segment is honoured. */
    lk_result_t rr;
    (void)lk_classify_ble(empty, sizeof(empty), smarttag, sizeof(smarttag), MAC_RANDOM, 1, &rr);
    CHECK(rr.match.category == LK_CAT_SMARTTAG, "scan response parsed");

    /* Unrelated device stays unclassified. */
    const uint8_t generic[] = {2, 0x01, 0x06, 5, 0x09, 'B', 'u', 'd', 's'};
    r = ble(generic, sizeof(generic), MAC_PLAIN, 0);
    CHECK(r.match.category == LK_CAT_NONE || r.match.confidence == LK_CONF_NONE, "generic device ignored");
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

static void test_wifi(void)
{
    uint8_t f[256];
    lk_result_t r;

    const uint8_t ring_mac[6] = {0x00, 0xb4, 0x63, 1, 2, 3};
    size_t n = beacon(f, ring_mac, "HomeNet", NULL, 0);
    (void)lk_classify_wifi(f, n, &r);
    CHECK(r.match.category == LK_CAT_RING && r.match.confidence == LK_CONF_MEDIUM && r.channel == 6, "ring beacon");
    CHECK(strcmp(r.name, "HomeNet") == 0, "beacon ssid");

    const uint8_t local_mac[6] = {0x02, 0x00, 0x00, 1, 2, 3};
    n = beacon(f, local_mac, "Flock-A1B2C3", NULL, 0);
    (void)lk_classify_wifi(f, n, &r);
    CHECK(r.match.category == LK_CAT_FLOCK && r.match.confidence == LK_CONF_WEAK, "flock ssid weak");

    n = beacon(f, local_mac, "Ring-1234", NULL, 0);
    (void)lk_classify_wifi(f, n, &r);
    CHECK(r.match.category == LK_CAT_RING, "ring setup ssid");

    /* Axon transmitter on a data frame. */
    memset(f, 0, sizeof(f));
    f[0] = 0x08;
    const uint8_t axon_mac[6] = {0x00, 0x25, 0xdf, 9, 9, 9};
    memcpy(f + 10, axon_mac, 6);
    (void)lk_classify_wifi(f, 40, &r);
    CHECK(r.match.category == LK_CAT_AXON && r.match.confidence == LK_CONF_MEDIUM, "axon data frame");

    /* Hikvision beacon. */
    const uint8_t hik[6] = {0x04, 0x03, 0x12, 1, 2, 3};
    n = beacon(f, hik, "cam", NULL, 0);
    (void)lk_classify_wifi(f, n, &r);
    CHECK(r.match.category == LK_CAT_CAMERA, "hikvision beacon");

    /* Remote ID vendor IE in a beacon. */
    uint8_t ie[2 + 5 + 25] = {221, 30, 0xfa, 0x0b, 0xbc, 0x0d, 0x07, 0x02, 0x12};
    memcpy(ie + 9, "SKY-123", 7);
    n = beacon(f, local_mac, "DRONE", ie, sizeof(ie));
    (void)lk_classify_wifi(f, n, &r);
    CHECK(r.match.category == LK_CAT_DRONE && r.remote_id && strcmp(r.drone_id, "SKY-123") == 0, "wifi remote id");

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
    (void)lk_classify_wifi(f, at, &r);
    CHECK(r.match.category == LK_CAT_FLOCK && r.match.confidence == LK_CONF_MEDIUM, "flock probe fingerprint");

    /* Pwnagotchi peer beacon. */
    const char *json = "{\"name\":\"pwny\",\"pwnd_tot\":3}";
    uint8_t vie[64] = {221, 0};
    vie[1] = (uint8_t)strlen(json);
    memcpy(vie + 2, json, strlen(json));
    const uint8_t pwn_mac[6] = {0xde, 0xad, 0xbe, 0xef, 0xde, 0xad};
    n = beacon(f, pwn_mac, "", vie, 2 + strlen(json));
    (void)lk_classify_wifi(f, n, &r);
    CHECK(r.match.category == LK_CAT_HACKTOOL && r.match.confidence == LK_CONF_STRONG && strcmp(r.name, "pwny") == 0,
          "pwnagotchi");

    /* Truncated IE: payload invalid, address evidence still applies. */
    n = beacon(f, ring_mac, "X", NULL, 0);
    f[n++] = 221;
    f[n++] = 50;
    (void)lk_classify_wifi(f, n, &r);
    CHECK(!r.payload_valid && r.match.category == LK_CAT_RING, "truncated beacon keeps vendor evidence");
}

static void test_rules(void)
{
    lk_rule_t rules[6];
    CHECK(lk_rule_parse_line("# comment", &rules[0]) == 0, "comment skipped");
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
    lk_rules_set(rules, 6);

    lk_result_t r;
    const uint8_t mac1[6] = {0xaa, 0xbb, 0xcc, 1, 2, 3};
    const uint8_t empty[] = {2, 0x01, 0x06};
    r = ble(empty, sizeof(empty), mac1, 1);
    CHECK(r.match.category == LK_CAT_FLOCK && strcmp(r.match.evidence, "My camera") == 0, "oui rule matches");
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
    const uint8_t local_mac[6] = {0x02, 0, 0, 1, 2, 3};
    size_t n = beacon(f, local_mac, "xxCORPCAMxx", NULL, 0);
    (void)lk_classify_wifi(f, n, &r);
    CHECK(r.match.category == LK_CAT_CAMERA, "ssid rule matches");
    lk_rules_set(NULL, 0);
    r = ble(empty, sizeof(empty), mac2, 1);
    CHECK(r.match.confidence == LK_CONF_NONE, "rules cleared");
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

static void test_fuzz(void)
{
    uint32_t rng = 0xabc123u;
    uint8_t buf[300];
    unsigned valid = 0;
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
        lk_result_t r;
        valid += lk_classify_wifi(buf, n, &r);
        const size_t a = n > 31 ? 31 : n;
        valid += lk_classify_ble(buf, a, buf + a, (n - a) > 31 ? 31 : n - a, buf, buf[0] & 3, &r);
        CHECK(strlen(r.name) < LK_NAME_LEN && strlen(r.drone_id) < LK_ID_LEN, "fuzz strings bounded");
    }
    printf("fuzz: %u classified of 400000 random inputs\n", valid);
}

int main(void)
{
    test_ble();
    test_wifi();
    test_rules();
    test_meta();
    const int before = s_fail;
    test_fuzz();
    printf("%d checks passed, %d failed%s\n", s_pass, s_fail, s_fail == before ? "" : " (in fuzz)");
    return s_fail == 0 ? 0 : 1;
}
