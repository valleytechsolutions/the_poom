# SPDX-License-Identifier: MIT
# LOOKOUT: passive BLE + Wi-Fi recon engine and signature classifier.
# The classifier (poom_lookout_sig.c) is plain C with no ESP-IDF dependency so
# tests/host/test_lookout_sig.c can exercise it on a PC.
idf_component_register(
    SRCS "src/poom_lookout_sig.c" "src/poom_lookout.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_timer esp_wifi bt poom_ble_gatt_client poom_ble_scan poom_wifi_ctrl sd_card
)
