// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 THE POOM

/*
 * ZEN > NFC > MAGIC: on-device MIFARE Classic magic-card (gen1a) cloning.
 *
 * Two steps, entirely on the POOM screen:
 *   1. READ a source card (dictionary key recovery + full read into RAM).
 *   2. WRITE that image onto a gen1a "magic" card over the backdoor, UID and
 *      all, then verify.
 *
 * Runs on the POOM's existing poom_nfc RF stack via the gen1a primitives in
 * poom_nfc_mifare_classic; no CLI needed.
 */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Launch the magic-card cloning scene.
 *
 * Takes over the display and buttons on its own task. On exit it returns the
 * user to the ZEN > NFC menu (publishes the menu resume token).
 */
void menu_nfc_magic_show(void);

#ifdef __cplusplus
}
#endif
