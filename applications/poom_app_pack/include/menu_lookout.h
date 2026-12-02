// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

#ifndef MENU_LOOKOUT_H
#define MENU_LOOKOUT_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Opens BEAST > THREAT DETECT (LOOKOUT recon, focused watches,
 *        targets, settings and the fox hunt).
 *
 * Runs on its own task and returns immediately. Publishes
 * "poom/menu/resume" when the user leaves (or when it cannot start).
 */
void menu_lookout_show(void);

/** @return true while the THREAT DETECT screens own the display and radios. */
bool menu_lookout_is_active(void);

/**
 * @brief Asks THREAT DETECT to close and waits (bounded) until it has
 *        released the radios, LEDs and buzzer. Safe to call when inactive.
 *        Must not be called from the THREAT DETECT task itself.
 */
void menu_lookout_stop(void);

#ifdef __cplusplus
}
#endif

#endif /* MENU_LOOKOUT_H */
