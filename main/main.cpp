#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "i2c.h"
#include "poom_sbus.h"
#include "button_driver.h"
#include "nvs_flash.h"
#include "poom_boot_policy.h"
#include "poom_menu.h"
#include "Arduboy2.h"
#include "esp_system.h"
#if CONFIG_ZB_ENABLED
#include "zb_cli.h"
#endif
//#include "app_nfc.h"
#include "cli_nfc.h"

/* Web DFU writes the new firmware to ota_1; on its first boot it copies itself
 * to ota_0 here so the game-slot bootloader hook can't revert the update. */
static void fw_update_screen_(const char* line1, const char* line2)
{
    poom_arduboy_clear();
    poom_arduboy_set_cursor(4, 16);
    (void)poom_arduboy_print(line1);
    poom_arduboy_set_cursor(4, 32);
    (void)poom_arduboy_print(line2);
}

static void fw_update_progress_(uint8_t percent, void* user)
{
    char line[24];
    (void)user;
    fw_update_screen_("FINISHING UPDATE", "DO NOT POWER OFF");
    (void)snprintf(line, sizeof(line), "%u%%", (unsigned)percent);
    poom_arduboy_set_cursor(4, 48);
    (void)poom_arduboy_print(line);
    poom_arduboy_display();
}

static void fw_update_finish_if_pending_(void)
{
    if (!poom_boot_policy_fw_update_pending()) {
        return;
    }
    poom_arduboy_begin();
    fw_update_progress_(0U, NULL);
    const esp_err_t err = poom_boot_policy_finish_fw_update(fw_update_progress_, NULL);
    if (err == ESP_OK) {
        fw_update_screen_("UPDATE COMPLETE", "RESTARTING...");
        poom_arduboy_display();
        vTaskDelay(pdMS_TO_TICKS(800));
        esp_restart();
    }
    printf("fw update promotion failed: %s\n", esp_err_to_name(err));
    fw_update_screen_("UPDATE FAILED", esp_err_to_name(err));
    poom_arduboy_display();
    vTaskDelay(pdMS_TO_TICKS(2500));
}

#if CONFIG_ZB_ENABLED
__attribute__((weak))
void esp_zb_app_signal_handler(esp_zb_app_signal_t* signal_struct)
{
    (void)signal_struct;
    printf("fake \n\r");
}
#endif



extern "C" void app_main(void)
{
	const TickType_t xDelay = 500 / portTICK_PERIOD_MS;
    (void)poom_boot_policy_init();
    (void)poom_boot_policy_apply_startup_policy();
    i2c_init();
    fw_update_finish_if_pending_();
    poom_sbus_init(); 
    poom_sbus_start(4, 4096);
    button_module_begin();
    app_poom_menu_principal();
    while(1){
		vTaskDelay( xDelay );

	}

}
