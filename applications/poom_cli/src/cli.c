/* Console example

   This example code is in the Public Domain (or CC0 licensed, at your option.)

   Unless required by applicable law or agreed to in writing, this
   software is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
   CONDITIONS OF ANY KIND, either express or implied.
*/

#include "cli.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_console.h"
#include "esp_stdio.h"
#include "esp_log.h"
#include "esp_system.h"
#include "linenoise/linenoise.h"
#include "nvs_flash.h"
#include "soc/soc_caps.h"


#if POOM_CLI_LOG_ENABLED
static const char* POOM_CLI_TAG = "poom_console";

#define POOM_CLI_PRINTF_E(fmt, ...)                                                  \
    printf("[E] [%s] %s:%d: " fmt "\n", POOM_CLI_TAG, __func__, __LINE__,           \
           ##__VA_ARGS__)

#define POOM_CLI_PRINTF_W(fmt, ...)                                                  \
    printf("[W] [%s] %s:%d: " fmt "\n", POOM_CLI_TAG, __func__, __LINE__,           \
           ##__VA_ARGS__)

#define POOM_CLI_PRINTF_I(fmt, ...)                                                  \
    printf("[I] [%s] %s:%d: " fmt "\n", POOM_CLI_TAG, __func__, __LINE__,           \
           ##__VA_ARGS__)

#if POOM_CLI_DEBUG_LOG_ENABLED
#define POOM_CLI_PRINTF_D(fmt, ...)                                                  \
    printf("[D] [%s] %s:%d: " fmt "\n", POOM_CLI_TAG, __func__, __LINE__,           \
           ##__VA_ARGS__)
#else
#define POOM_CLI_PRINTF_D(...)                                                        \
    do                                                                                \
    {                                                                                 \
    } while(0)
#endif
#else
#define POOM_CLI_PRINTF_E(...)                                                        \
    do                                                                                \
    {                                                                                 \
    } while(0)
#define POOM_CLI_PRINTF_W(...)                                                        \
    do                                                                                \
    {                                                                                 \
    } while(0)
#define POOM_CLI_PRINTF_I(...)                                                        \
    do                                                                                \
    {                                                                                 \
    } while(0)
#define POOM_CLI_PRINTF_D(...)                                                        \
    do                                                                                \
    {                                                                                 \
    } while(0)
#endif

#define PROMPT_STR "poom"

static ctrl_c_callback_t ctrl_c_callback = NULL;
static volatile bool console_paused = false;
static bool console_active = false;
static bool s_console_ready = false;
static bool s_console_owner = false;
static bool s_console_io_installed = false;
#define POOM_CLI_HISTORY_LEN 32
#define POOM_CLI_PAUSE_WAIT_MS 2000
static volatile bool s_console_cmd_running = false;
static TaskHandle_t volatile s_console_task = NULL;
static void (*s_registrar_cmds_fn)(void) = NULL;

void poom_console_register_ctrl_c_handler(ctrl_c_callback_t callback) {
  ctrl_c_callback = callback;
}

/**
 * @brief Internal helper for `unregister_ctrl_c_handler`.
 *
 * @return void
 */
static void unregister_ctrl_c_handler() {
  ctrl_c_callback = NULL;
}

/**
 * @brief Internal helper for `register_commands`.
 *
 * @return void
 */
static void register_commands() {
  esp_console_register_help_command();
}


/**
 * @brief Internal helper for `initialize_nvs`.
 *
 * @return void
 */
static void initialize_nvs(void) {
  esp_err_t err = nvs_flash_init();
  if (err == ESP_ERR_NVS_NO_FREE_PAGES ||
      err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    ESP_ERROR_CHECK(nvs_flash_erase());
    err = nvs_flash_init();
  }
  ESP_ERROR_CHECK(err);
}

/**
 * @brief Internal helper for `initialize_console`.
 *
 * @return void
 */
static void initialize_console(void) {
  if (s_console_ready) {
    return;
  }

  fflush(stdout);
  fsync(fileno(stdout));

  setvbuf(stdin, NULL, _IONBF, 0);

  /* Set the console up directly instead of through esp_console_new_repl_*():
   * that helper spawns a REPL task we never start (4 KB leaked forever) and
   * aborts via ESP_ERROR_CHECK when POOM WEB already initialised esp_console,
   * which rebooted the POOM on BEAST > CLI after using POOM WEB. */
  esp_console_config_t console_config = ESP_CONSOLE_CONFIG_DEFAULT();
#if CONFIG_LOG_COLORS
  console_config.hint_color = atoi(LOG_COLOR_CYAN);
#else
  console_config.hint_color = -1;
#endif
  const esp_err_t init_err = esp_console_init(&console_config);
  if (init_err == ESP_OK) {
    s_console_owner = true;
  } else if (init_err == ESP_ERR_INVALID_STATE) {
    s_console_owner = false; /* shared with POOM WEB: reuse, never deinit */
  } else {
    POOM_CLI_PRINTF_E("esp_console_init failed: %s", esp_err_to_name(init_err));
    return;
  }

  linenoiseSetMultiLine(1);
  linenoiseSetCompletionCallback(&esp_console_get_completion);
  linenoiseSetHintsCallback((linenoiseHintsCallback *)&esp_console_get_hint);
  (void)linenoiseSetMaxLineLen(console_config.max_cmdline_length);
  (void)linenoiseHistorySetMaxLen(POOM_CLI_HISTORY_LEN);

  s_console_io_installed = (esp_stdio_install_io_driver() == ESP_OK);
  s_console_ready = true;
}

/**
 * @brief Internal helper for `deinitialize_console`.
 *
 * @return void
 */
static void deinitialize_console(void)
{
    if (!s_console_ready)
    {
        return;
    }

    fflush(stdout);
    linenoiseHistoryFree();
    if (s_console_owner)
    {
        (void)esp_console_deinit();
        s_console_owner = false;
    }
    if (s_console_io_installed)
    {
        esp_stdio_uninstall_io_driver();
        s_console_io_installed = false;
    }
    s_console_ready = false;
}

/**
 * @brief Internal helper for `poom_console_banner`.
 *
 * @return void
 */
static void poom_console_banner(void)
{
    printf(
        "\n"
        "██████╗  ██████╗  ██████╗ ███╗   ███╗\n"
        "██╔══██╗██╔═══██╗██╔═══██╗████╗ ████║\n"
        "██████╔╝██║   ██║██║   ██║██╔████╔██║\n"
        "██╔═══╝ ██║   ██║██║   ██║██║╚██╔╝██║\n"
        "██║     ╚██████╔╝╚██████╔╝██║ ╚═╝ ██║\n"
        "╚═╝      ╚═════╝  ╚═════╝ ╚═╝     ╚═╝\n"
        "\n"
        "PENTEST · PLAY · CREATE\n"
        "\n");
}

/**
 * @brief Internal helper for `poom_console_default`.
 *
 * @return void
 */
static void poom_console_default() {
  const char *prompt = LOG_COLOR_I PROMPT_STR "> " LOG_RESET_COLOR;
  poom_console_banner();

  printf(
        "Welcome to POOM interactive console\n"
        "Type 'help' to list available commands\n"
        "Use ↑ ↓ for command history\n"
        "Press TAB for auto-completion\n"
        "Ctrl+C to cancel running command\n"
        "\n");

  int probe_status = linenoiseProbe();
  if (probe_status) { /* zero indicates success */
      printf(
            "⚠ Limited terminal detected\n"
            "Line editing and history disabled\n"
            "Tip: use minicom, screen, or Putty\n"
            "\n");
    linenoiseSetDumbMode(1);
#if CONFIG_LOG_COLORS
    prompt = PROMPT_STR "> ";
#endif  // CONFIG_LOG_COLORS
  }

restart:
  while (true) {
    if (console_paused) {
      vTaskDelay(pdMS_TO_TICKS(100));
      continue;
    }

    char *line = linenoise(prompt);
    if (line == NULL) { /* Break on EOF or error */
      break;
    }

    if (strlen(line) > 0) {
      linenoiseHistoryAdd(line);
#if CONFIG_STORE_HISTORY
      linenoiseHistorySave(HISTORY_PATH);
#endif
    }

    int ret;
    s_console_task = xTaskGetCurrentTaskHandle();
    s_console_cmd_running = true;
    esp_err_t err = esp_console_run(line, &ret);
    s_console_cmd_running = false;
    if (err == ESP_ERR_NOT_FOUND) {
      printf("Command not found\n");
    } else if (err == ESP_ERR_INVALID_ARG) {
    } else if (err == ESP_OK && ret != ESP_OK) {
      printf("Command returned non-zero  err code: 0x%x (%s)\n", ret,
             esp_err_to_name(ret));
    } else if (err != ESP_OK) {
      printf("Console error: %s\n", esp_err_to_name(err));
    }

    linenoiseFree(line);
  }

  if (ctrl_c_callback) {
    ctrl_c_callback();
    unregister_ctrl_c_handler();
  }
  goto restart;

  POOM_CLI_PRINTF_E("Finished console");
  esp_console_deinit();
}

//static void register_commands() {
//  /* Register commands */
//  esp_console_register_help_command();
//}

void poom_console_begin(void (*registrar_cmds_fn)(void)) {
  esp_log_level_set("poom_console", ESP_LOG_NONE);
  console_active = true;

    s_registrar_cmds_fn = registrar_cmds_fn;
    initialize_nvs();
    initialize_console();
    register_commands();
    if (registrar_cmds_fn) {
        registrar_cmds_fn();
    }
    poom_console_default();
}

void poom_console_pause(void) {
  if (!console_paused) {
    console_paused = true;
    /* A running command's argv points into the console line buffer that
     * esp_console_deinit() frees: let it finish first (bounded). */
    if (xTaskGetCurrentTaskHandle() != s_console_task) {
      TickType_t waited = 0;
      while (s_console_cmd_running && (waited < pdMS_TO_TICKS(POOM_CLI_PAUSE_WAIT_MS))) {
        vTaskDelay(pdMS_TO_TICKS(10));
        waited += pdMS_TO_TICKS(10);
      }
      if (s_console_cmd_running) {
        POOM_CLI_PRINTF_E("console command still running, pausing anyway");
      }
    }
    POOM_CLI_PRINTF_I("Console paused");
    printf("\n[Console paused - UART Bridge mode active]\n");
    fflush(stdout);
    deinitialize_console();
  }
}

void poom_console_resume(void) {
  if (console_paused) {
    initialize_console();
    register_commands();
    if (s_registrar_cmds_fn) {
        s_registrar_cmds_fn();
    }
    console_paused = false;
    POOM_CLI_PRINTF_I("Console resumed");
    printf("\n[Console resumed]\n");
    fflush(stdout);
  }
}

bool poom_console_is_paused(void) {
  return console_paused;
}

bool poom_console_is_active(void) {
  return console_active;
}
