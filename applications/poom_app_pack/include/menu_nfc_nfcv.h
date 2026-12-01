// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 THE POOM

/* ZEN > NFC > NFC-V: ISO 15693 reader scene. */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Launch the NFC-V (ISO 15693) reader scene.
 *
 * Spawns its own UI task; returns immediately. Publishes the menu resume
 * token when the user backs out.
 */
void menu_nfc_nfcv_show(void);

#ifdef __cplusplus
}
#endif
