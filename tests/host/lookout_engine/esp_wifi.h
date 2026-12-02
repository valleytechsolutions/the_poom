/* Host stub for the LOOKOUT engine test: promiscuous-mode API surface. */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
typedef enum { WIFI_PKT_MGMT, WIFI_PKT_CTRL, WIFI_PKT_DATA, WIFI_PKT_MISC } wifi_promiscuous_pkt_type_t;
typedef struct
{
    int8_t rssi;
    uint8_t channel;
    uint16_t sig_len;
    uint8_t rx_state;
} wifi_pkt_rx_ctrl_t;
typedef struct
{
    wifi_pkt_rx_ctrl_t rx_ctrl;
    uint8_t payload[];
} wifi_promiscuous_pkt_t;
typedef struct
{
    uint32_t filter_mask;
} wifi_promiscuous_filter_t;
#define WIFI_PROMIS_FILTER_MASK_MGMT (1U << 0)
#define WIFI_PROMIS_FILTER_MASK_DATA (1U << 2)
typedef enum { WIFI_SECOND_CHAN_NONE = 0 } wifi_second_chan_t;
typedef enum { WIFI_BAND_MODE_2G_ONLY = 1, WIFI_BAND_MODE_5G_ONLY, WIFI_BAND_MODE_AUTO } wifi_band_mode_t;
typedef void (*wifi_promiscuous_cb_t)(void *buf, wifi_promiscuous_pkt_type_t type);
esp_err_t esp_wifi_set_promiscuous(bool en);
esp_err_t esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb);
esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t *filter);
esp_err_t esp_wifi_set_channel(uint8_t primary, wifi_second_chan_t second);
esp_err_t esp_wifi_set_band_mode(wifi_band_mode_t mode);
