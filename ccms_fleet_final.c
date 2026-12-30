/*
 * CCMS ESP32 — 1P2W Single-Phase Meter + AWS IoT Fleet Provisioning
 * =================================================================
 * Version: v3-GENERAL-FAULTS
 *
 * General Faults published on evt/<imei>/fault:
 *   OV    — Over Voltage (L-N > 270 V)
 *   UV    — Under Voltage (L-N < 170 V)
 *   OL    — Over Load (> 48 A)
 *   PFl   — AC Power Failure (3 consecutive valid 0 V readings)
 *   DO    — Door Open (GPIO 23 LOW)
 *   SONF  — Switch ON — No Load (relay ON, I < 0.50 A for 2 valid polls)
 *   SOFF  — Switch OFF — Load Active (relay OFF, I >= 0.50 A)
 *
 * Fixes included:
 *   - Server(S) -> Auto(A) sunset/sunrise sync and NVS mode consistency.
 *   - Latch relay: removed current-based relay override that permanently
 *     disabled sun_relay_update(); added relay mutex and queued MQTT control.
 *   - Fault visibility: exact 7 General Faults (OV, UV, OL, PFl, DO,
 *     SONF, SOFF); PFl no longer reset on Modbus -1 reads; DO synced on
 *     reconnect; cooldown only updated on actual publish (5s cooldown);
 *     valid-reading guard on fault sync.
 *   - nvs_is_provisioned() checks length instead of 256-byte buffer.
 *   - ccms_hw_init() preserves restored battery-mode POWER_RELAY_PIN.
 *   - Early-exit on valid Modbus frame in mb_read_raw_try().
 *   - Non-blocking MQTT handler: telemetry/relay executed in app_main().
 *   - Reduced NVS wear in gps_solar_update() and added isfinite() JSON guards.
 */

#include <math.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "esp_crt_bundle.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_sntp.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"

#include "nvs.h"
#include "nvs_flash.h"

#include "cJSON.h"
#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_https_ota.h"
#include "mqtt_client.h"

static const char *TAG = "ccms";

/* ========================================================================== */
/* Configuration                                                              */
/* ========================================================================== */
#define MQTT_BROKER_URI "mqtts://ccms-iot.liege-microsystems.com"
#define MQTT_BROKER_PORT 8883
#define TEMPLATE_NAME "cms-fleet-prod"
#define NVS_NAMESPACE "ccms_certs"

#define PROVISION_TIMEOUT_MS 45000
#define MQTT_KEEPALIVE_PROV 30
#define MQTT_KEEPALIVE_DEV 60
#define WIFI_CONNECT_TIMEOUT_MS 60000
#define TELEMETRY_INTERVAL_MS (15UL * 60UL * 1000UL) /* 15 minutes */

#ifndef CONFIG_CCMS_WIFI_SSID
#define CONFIG_CCMS_WIFI_SSID "YOUR_WIFI_SSID"
#endif
#ifndef CONFIG_CCMS_WIFI_PASSWORD
#define CONFIG_CCMS_WIFI_PASSWORD "YOUR_WIFI_PASSWORD"
#endif
#ifndef CONFIG_CCMS_WIFI_MAX_RETRY
#define CONFIG_CCMS_WIFI_MAX_RETRY 20
#endif

/* Fleet provisioning MQTT topics */
#define TOPIC_CREATE_CERT "$aws/certificates/create/json"
#define TOPIC_CREATE_CERT_ACC "$aws/certificates/create/json/accepted"
#define TOPIC_CREATE_CERT_REJ "$aws/certificates/create/json/rejected"
#define TOPIC_PROVISION                                                        \
  "$aws/provisioning-templates/" TEMPLATE_NAME "/provision/json"
#define TOPIC_PROVISION_ACC                                                    \
  "$aws/provisioning-templates/" TEMPLATE_NAME "/provision/json/accepted"
#define TOPIC_PROVISION_REJ                                                    \
  "$aws/provisioning-templates/" TEMPLATE_NAME "/provision/json/rejected"

/* Event group bits */
#define BIT_CONNECTED BIT0
#define BIT_SUBSCRIBED BIT1
#define BIT_CERT_RECEIVED BIT2
#define BIT_PROV_ACCEPTED BIT3
#define BIT_ERROR BIT4

#define MAX_TOPIC_LEN 256
#define MAX_MQTT_JSON_LEN 12288

/* ========================================================================== */
/* GPIO / UART pins                                                           */
/* ========================================================================== */
#define RS485_UART_NUM UART_NUM_2
#define RS485_TX_PIN GPIO_NUM_17
#define RS485_RX_PIN GPIO_NUM_16
#define RS485_EN_PIN GPIO_NUM_4 /* DE pin, active-HIGH for TX */

#define GPS_UART_NUM UART_NUM_1
#define GPS_TX_PIN GPIO_NUM_27
#define GPS_RX_PIN GPIO_NUM_26

#define RELAY_SET_PIN GPIO_NUM_25
#define RELAY_RESET_PIN GPIO_NUM_33
#define POWER_RELAY_PIN GPIO_NUM_32
#define DOOR_PIN GPIO_NUM_23

#define IST_GMT_OFFSET_SEC 19800

/* ========================================================================== */
/* Modbus — 1P2W meter constants                                              */
/* ========================================================================== */
#define MB_SLAVE_ID 0x05
#define MB_FC 0x04 /* Read Input Registers */

/* ========================================================================== */
/* Embedded PEM blobs                                                         */
/* ========================================================================== */
extern const uint8_t root_ca_pem_start[] asm("_binary_AmazonRootCA1_pem_start");
extern const uint8_t root_ca_pem_end[] asm("_binary_AmazonRootCA1_pem_end");
extern const uint8_t
    claim_cert_pem_start[] asm("_binary_claim_certificate_pem_crt_start");
extern const uint8_t
    claim_cert_pem_end[] asm("_binary_claim_certificate_pem_crt_end");
extern const uint8_t
    claim_key_pem_start[] asm("_binary_claim_private_pem_key_start");
extern const uint8_t
    claim_key_pem_end[] asm("_binary_claim_private_pem_key_end");

/* ========================================================================== */
/* Global state                                                               */
/* ========================================================================== */
static void publish_telemetry_now(void);
static bool publish_fault(const char *code, bool active);
static void solar_save_to_nvs(void);
static int calc_sun_minutes(bool sunrise);
static void revert_to_auto_schedule(const char *reason);

static EventGroupHandle_t s_provision_events;
static EventGroupHandle_t s_wifi_events;

static char s_wifi_ssid[33] = {0};
static char s_wifi_password[65] = {0};
static char s_imei[16];
static char s_ownership_token[2048];
static char s_device_cert_pem[4096];
static char s_device_key_pem[4096];
static char s_thing_name[64];

static esp_mqtt_client_handle_t s_device_mqtt_client = NULL;
static volatile bool s_device_mqtt_connected = false;

static bool s_startup_telemetry_sent = false;
static time_t s_next_telemetry_epoch = 0;
static volatile bool s_force_telemetry = false;

/* Pending MQTT relay command: 0 = none, 1 = ON, 2 = OFF */
static volatile int s_pending_relay_cmd = 0;
static volatile bool s_pending_sun_check = false;

/* Mutexes */
static SemaphoreHandle_t s_modbus_mutex = NULL;
static SemaphoreHandle_t s_relay_mutex = NULL;

/* Modbus state */
static volatile bool s_force_fault_sync = false;
static volatile bool s_modbus_online = false;
static uint64_t s_last_modbus_detect_us = 0;
static uint64_t s_modbus_start_after_us = 0;

/* Power-failure tracking */
static volatile bool s_is_battery_mode = false;
static int s_low_volt_buffer = 0;
static int s_modbus_offline_count = 0;
static uint64_t s_last_power_check_us = 0;
static const uint64_t POWER_CHECK_INTERVAL_US = 2000ULL * 1000ULL;

#define VOLTAGE_DEAD_THRESH 50.0f
#define LATCH_LOAD_THRESHOLD_A 0.50f
#define LOW_VOLT_DEBOUNCE 3
#define MODBUS_DEAD_FOR_BATTERY 5
#define MODBUS_OFFLINE_DEBOUNCE 3
#define MODBUS_OFFLINE_COUNT_MAX 20

static volatile float s_cached_rv = 230.0f;
static volatile float s_cached_ri = 0.0f;
static volatile bool s_cache_valid = false;

static volatile bool s_relay_on = false;
static bool s_latch_low_confirmed = false;
static bool s_latch_load_above_threshold = false;
static bool s_latch_low_reading_pending = false;

#define FAULT_COOLDOWN_US (5ULL * 1000000ULL)
typedef struct {
  bool active;
  uint64_t last_publish_us;
} fault_state_t;
static fault_state_t s_fault[16];
static uint64_t s_last_fault_check_us = 0;

/* Wi-Fi */
#define WIFI_CONNECTED_BIT BIT0
#define WIFI_FAIL_BIT BIT1
static int s_wifi_retry = 0;
static esp_event_handler_instance_t s_wifi_any_id_instance = NULL;
static esp_event_handler_instance_t s_wifi_got_ip_instance = NULL;

/* GPS */
typedef struct {
  double lat, lon;
  int year, month, day, hour, minute, second;
  bool loc_valid, time_valid;
} gps_fix_t;

static gps_fix_t s_gps = {0};
static bool s_gps_locked_once = false;
static int s_sunrise_min = -1;
static int s_sunset_min = -1;
static bool s_solar_valid = false;
static int s_gps_sunrise_min = -1;
static int s_gps_sunset_min = -1;
static bool s_custom_schedule_active = false;
static int s_custom_set_day = -1;
static int s_custom_set_mon = -1;
static int s_custom_set_year = -1;
static bool s_mode_server = false;
static bool s_location_from_server = false;
static bool s_pending_gps_reacquire = false;
static char s_gps_line[128] = {0};
static int s_gps_line_len = 0;

/* MQTT chunk accumulator */
typedef struct {
  char topic[MAX_TOPIC_LEN];
  char data[MAX_MQTT_JSON_LEN];
  int total_len, collected;
  bool active;
} mqtt_chunk_accumulator_t;
static mqtt_chunk_accumulator_t s_acc = {0};

/* OTA Global State */
static volatile bool s_ota_pending = false;
static char s_ota_job_id[64] = {0};
static char s_ota_url[2048] = {0};

typedef struct {
  char job_id[64];
  char url[2048];
} ota_params_t;

/* Street Light Calculation Logic State */
#define STREET_LIGHT_WATTAGE 90.0f
static int s_nsl = 0;
static int s_nwsl = 0;
static float s_calib_a = 0.0f;
static bool s_is_calibrated = false;
static uint64_t s_current_became_positive_at_us = 0;
static uint64_t s_relay_turned_on_at_us = 0;
static volatile float s_cached_kwh = 0.0f;
static volatile float s_cached_kvah = 0.0f;

static void save_light_logic_to_nvs(void) {
  nvs_handle_t h;
  if (nvs_open("light_logic", NVS_READWRITE, &h) != ESP_OK)
    return;
  nvs_set_i32(h, "nsl", s_nsl);
  nvs_set_i32(h, "nwsl", s_nwsl);
  nvs_set_blob(h, "calib_a", &s_calib_a, sizeof(s_calib_a));
  nvs_set_u8(h, "is_calib", (uint8_t)s_is_calibrated);
  nvs_commit(h);
  nvs_close(h);
}

static void load_light_logic_from_nvs(void) {
  nvs_handle_t h;
  if (nvs_open("light_logic", NVS_READONLY, &h) == ESP_OK) {
    int32_t val = 0;
    if (nvs_get_i32(h, "nsl", &val) == ESP_OK) {
      s_nsl = val;
    }
    if (nvs_get_i32(h, "nwsl", &val) == ESP_OK) {
      s_nwsl = val;
    }
    size_t sz = sizeof(s_calib_a);
    nvs_get_blob(h, "calib_a", &s_calib_a, &sz);
    uint8_t v = 0;
    nvs_get_u8(h, "is_calib", &v);
    s_is_calibrated = (v == 1);
    nvs_close(h);
    ESP_LOGI(TAG,
             "Loaded light logic config from NVS: NSL=%d, NWSL=%d, "
             "calib_a=%.3f, is_calib=%d",
             s_nsl, s_nwsl, s_calib_a, s_is_calibrated);
  } else {
    ESP_LOGI(TAG,
             "No NVS light logic config found, using defaults: NSL=%d, NWSL=%d",
             s_nsl, s_nwsl);
  }
}

/* ========================================================================== */
/* 1P2W register map — pass reg_3xxxx directly (e.g. 30008 for voltage)       */
/* ========================================================================== */
#define REG_VOLTAGE 30008 /* Voltage (1 reg, * 0.1) -> V */
#define REG_CURRENT 30009 /* Current (1 reg, * 0.01) -> A */
#define REG_KW 30011      /* Active Power (1 reg, * 0.001) -> kW */
#define REG_PF 30012      /* Power Factor (1 reg, * 0.01) -> (0.00-1.00) */
#define REG_FREQ 30013    /* Frequency (1 reg, * 0.1) -> Hz */
#define REG_KWH 30015     /* Energy (2 regs, * 0.1) -> kWh (BE uint32) */
#define REG_KVAH 30017    /* Apparent Energy (2 regs, * 0.1) -> kVAh (BE u32) */
#define REG_KVA 30025     /* Apparent Power (1 reg, * 0.001) -> kVA */

/* Fault thresholds */
#define FAULT_OV_THRESH 270.0f /* Over Voltage   V > 270 V  */
#define FAULT_UV_THRESH 170.0f /* Under Voltage  V < 170 V  */
#define FAULT_OL_THRESH 48.0f  /* Over Load      I > 48 A   */
#define FAULT_PFl_ZERO_POLLS 3

static float s_fault_voltage = -1.0f;
static float s_fault_current = -1.0f;
static unsigned s_zero_voltage_polls = 0;
static bool s_ac_mains_failed = false;

/* Fault indices — exact General Faults bit positions */
typedef enum {
  FIDX_OV = 0,
  FIDX_UV,
  FIDX_OL,
  FIDX_SONF = 4, /* Keep existing telemetry fault bit positions. */
  FIDX_PFl,
  FIDX_DO,
  FIDX_SOFF,
  FIDX_MAX
} fault_idx_t;

/* ========================================================================== */
/* Utility                                                                    */
/* ========================================================================== */
static bool str_contains(const char *h, const char *n) {
  return h && n && strstr(h, n) != NULL;
}

static bool pem_cert_is_valid(const char *p) {
  return p && str_contains(p, "-----BEGIN CERTIFICATE-----") &&
         str_contains(p, "-----END CERTIFICATE-----") && strlen(p) >= 128;
}

static bool pem_key_is_valid(const char *p) {
  return p && str_contains(p, "-----BEGIN") &&
         str_contains(p, "PRIVATE KEY-----") && str_contains(p, "-----END") &&
         strlen(p) >= 128;
}

static void safe_copy(char *dst, size_t sz, const char *src) {
  if (!dst || !sz)
    return;
  if (!src) {
    dst[0] = '\0';
    return;
  }
  strncpy(dst, src, sz - 1);
  dst[sz - 1] = '\0';
}

static float clamp_non_negative(float v) { return v < 0.0f ? 0.0f : v; }

static void cjson_add_float_0_2f(cJSON *root, const char *key, float val) {
  if (!isfinite(val))
    val = 0.0f;
  char buf[32];
  snprintf(buf, sizeof(buf), "%.2f", val);
  cJSON *item = cJSON_CreateRaw(buf);
  if (item)
    cJSON_AddItemToObject(root, key, item);
}

static void cjson_add_float_0_3f(cJSON *root, const char *key, float val) {
  if (!isfinite(val))
    val = 0.0f;
  char buf[32];
  snprintf(buf, sizeof(buf), "%.3f", val);
  cJSON *item = cJSON_CreateRaw(buf);
  if (item)
    cJSON_AddItemToObject(root, key, item);
}

static void cjson_add_float_0_15f(cJSON *root, const char *key, double val) {
  if (!isfinite(val))
    val = 0.0;
  char buf[64];
  snprintf(buf, sizeof(buf), "%.15f", val);
  cJSON *item = cJSON_CreateRaw(buf);
  if (item)
    cJSON_AddItemToObject(root, key, item);
}

/* ========================================================================== */
/* NVS helpers                                                                */
/* ========================================================================== */
static esp_err_t nvs_save_device_certs(void) {
  if (!pem_cert_is_valid(s_device_cert_pem) ||
      !pem_key_is_valid(s_device_key_pem))
    return ESP_ERR_INVALID_ARG;
  nvs_handle_t h;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h);
  if (err != ESP_OK)
    return err;
  err = nvs_set_str(h, "dev_cert", s_device_cert_pem);
  if (err == ESP_OK)
    err = nvs_set_str(h, "dev_key", s_device_key_pem);
  if (err == ESP_OK)
    err = nvs_set_str(h, "thing", s_thing_name);
  if (err == ESP_OK)
    err = nvs_set_u8(h, "provisioned", 1);
  if (err == ESP_OK)
    err = nvs_commit(h);
  nvs_close(h);
  return err;
}

static bool nvs_is_provisioned(void) {
  nvs_handle_t h;
  if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK)
    return false;
  uint8_t flag = 0;
  size_t csz = 0, ksz = 0;
  esp_err_t ef = nvs_get_u8(h, "provisioned", &flag);
  esp_err_t ec = nvs_get_str(h, "dev_cert", NULL, &csz);
  esp_err_t ek = nvs_get_str(h, "dev_key", NULL, &ksz);
  nvs_close(h);
  if (ef != ESP_OK || flag != 1 || ec != ESP_OK || ek != ESP_OK)
    return false;
  return (csz >= 128 && csz < sizeof(s_device_cert_pem) && ksz >= 128 &&
          ksz < sizeof(s_device_key_pem));
}

static esp_err_t nvs_clear_provisioned_flag(void) {
  nvs_handle_t h;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h);
  if (err != ESP_OK)
    return err;
  err = nvs_set_u8(h, "provisioned", 0);
  if (err == ESP_OK)
    err = nvs_commit(h);
  nvs_close(h);
  return err;
}

static esp_err_t nvs_load_device_certs(char *cert, size_t csz, char *key,
                                       size_t ksz) {
  if (!cert || !csz || !key || !ksz)
    return ESP_ERR_INVALID_ARG;
  nvs_handle_t h;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READONLY, &h);
  if (err != ESP_OK)
    return err;
  size_t cn = csz, kn = ksz;
  err = nvs_get_str(h, "dev_cert", cert, &cn);
  if (err == ESP_OK)
    err = nvs_get_str(h, "dev_key", key, &kn);
  nvs_close(h);
  if (err != ESP_OK)
    return err;
  if (!pem_cert_is_valid(cert) || !pem_key_is_valid(key))
    return ESP_ERR_INVALID_CRC;
  return ESP_OK;
}

/* ========================================================================== */
/* Credentials Load/Save (NVS)                                                */
/* ========================================================================== */
static void load_credentials_from_nvs(void) {
  nvs_handle_t h;
  esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h);
  bool needs_save = false;

  if (err == ESP_OK) {
    size_t sz = sizeof(s_wifi_ssid);
    if (nvs_get_str(h, "wifi_ssid", s_wifi_ssid, &sz) != ESP_OK) {
      safe_copy(s_wifi_ssid, sizeof(s_wifi_ssid), CONFIG_CCMS_WIFI_SSID);
      nvs_set_str(h, "wifi_ssid", s_wifi_ssid);
      needs_save = true;
    }

    sz = sizeof(s_wifi_password);
    if (nvs_get_str(h, "wifi_pass", s_wifi_password, &sz) != ESP_OK) {
      safe_copy(s_wifi_password, sizeof(s_wifi_password),
                CONFIG_CCMS_WIFI_PASSWORD);
      nvs_set_str(h, "wifi_pass", s_wifi_password);
      needs_save = true;
    }

    sz = sizeof(s_imei);
    if (nvs_get_str(h, "imei", s_imei, &sz) != ESP_OK) {
#ifdef CONFIG_DEVICE_IMEI
      safe_copy(s_imei, sizeof(s_imei), CONFIG_DEVICE_IMEI);
#else
      safe_copy(s_imei, sizeof(s_imei), "123456789012345");
#endif
      nvs_set_str(h, "imei", s_imei);
      needs_save = true;
    }

    if (needs_save) {
      nvs_commit(h);
      ESP_LOGI(TAG, "Stored default credentials from Kconfig/defaults to NVS");
    }
    nvs_close(h);
  } else {
    ESP_LOGW(TAG, "NVS open failed for namespace %s, using defaults",
             NVS_NAMESPACE);
    safe_copy(s_wifi_ssid, sizeof(s_wifi_ssid), CONFIG_CCMS_WIFI_SSID);
    safe_copy(s_wifi_password, sizeof(s_wifi_password),
              CONFIG_CCMS_WIFI_PASSWORD);
#ifdef CONFIG_DEVICE_IMEI
    safe_copy(s_imei, sizeof(s_imei), CONFIG_DEVICE_IMEI);
#else
    safe_copy(s_imei, sizeof(s_imei), "123456789012345");
#endif
  }

  ESP_LOGI(TAG, "Loaded SSID: %s", s_wifi_ssid);
  ESP_LOGI(TAG, "Loaded IMEI: %s", s_imei);
}

/* ========================================================================== */
/* IMEI                                                                       */
/* ========================================================================== */
static void read_device_imei(char *buf, size_t len) {
  if (s_imei[0] == '\0') {
    load_credentials_from_nvs();
  }
  if (buf != s_imei) {
    safe_copy(buf, len, s_imei);
  }
  ESP_LOGI(TAG, "Device IMEI: %s", s_imei);
}

/* ========================================================================== */
/* Wi-Fi                                                                      */
/* ========================================================================== */
static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id,
                               void *data) {
  (void)arg;
  if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
    esp_wifi_connect();
    return;
  }
  if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
    s_wifi_retry++;
    if ((s_wifi_retry % 5) == 1)
      ESP_LOGW(TAG, "Wi-Fi disconnected, retry=%d", s_wifi_retry);
    xEventGroupClearBits(s_wifi_events, WIFI_CONNECTED_BIT);
    esp_wifi_connect();
    return;
  }
  if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
    ip_event_got_ip_t *ev = data;
    ESP_LOGI(TAG, "Wi-Fi connected, IP: " IPSTR, IP2STR(&ev->ip_info.ip));
    s_wifi_retry = 0;
    xEventGroupSetBits(s_wifi_events, WIFI_CONNECTED_BIT);
  }
}

static esp_err_t wifi_init_sta_blocking(void) {
  if (!strcmp(s_wifi_ssid, "YOUR_WIFI_SSID") || s_wifi_ssid[0] == '\0') {
    ESP_LOGE(TAG, "Wi-Fi SSID is not configured in NVS or Kconfig!");
    return ESP_ERR_INVALID_ARG;
  }
  s_wifi_events = xEventGroupCreate();
  if (!s_wifi_events)
    return ESP_ERR_NO_MEM;

  ESP_ERROR_CHECK(esp_netif_init());
  ESP_ERROR_CHECK(esp_event_loop_create_default());
  esp_netif_create_default_wifi_sta();

  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  ESP_ERROR_CHECK(esp_wifi_init(&cfg));
  ESP_ERROR_CHECK(esp_event_handler_instance_register(
      WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL,
      &s_wifi_any_id_instance));
  ESP_ERROR_CHECK(esp_event_handler_instance_register(
      IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL,
      &s_wifi_got_ip_instance));

  wifi_config_t wc = {0};
  strncpy((char *)wc.sta.ssid, s_wifi_ssid, sizeof(wc.sta.ssid) - 1);
  strncpy((char *)wc.sta.password, s_wifi_password,
          sizeof(wc.sta.password) - 1);
  wc.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
  wc.sta.pmf_cfg.capable = true;
  wc.sta.pmf_cfg.required = false;

  ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
  ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
  ESP_ERROR_CHECK(esp_wifi_start());
  ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

  ESP_LOGI(TAG, "Connecting to Wi-Fi: %s", s_wifi_ssid);
  EventBits_t bits = xEventGroupWaitBits(
      s_wifi_events, WIFI_CONNECTED_BIT | WIFI_FAIL_BIT, pdFALSE, pdFALSE,
      pdMS_TO_TICKS(WIFI_CONNECT_TIMEOUT_MS));
  if (bits & WIFI_CONNECTED_BIT) {
    esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, "pool.ntp.org");
    esp_sntp_init();
    return ESP_OK;
  }
  if (bits & WIFI_FAIL_BIT)
    return ESP_FAIL;
  return ESP_ERR_TIMEOUT;
}

/* ========================================================================== */
/* RS485 / Modbus — 1P2W (FC=0x04, 16-bit integer registers)                  */
/* ========================================================================== */
static uint16_t mb_crc16(const uint8_t *buf, int len) {
  uint16_t crc = 0xFFFF;
  for (int i = 0; i < len; i++) {
    crc ^= buf[i];
    for (int b = 0; b < 8; b++)
      crc = (crc & 1) ? ((crc >> 1) ^ 0xA001) : (crc >> 1);
  }
  return crc;
}

static bool mb_find_valid_frame(const uint8_t *buf, int got, uint16_t words,
                                uint8_t *out) {
  int expected = 5 + (words * 2);
  for (int i = 0; i <= got - expected; i++) {
    if (buf[i] != MB_SLAVE_ID)
      continue;
    if (buf[i + 1] != MB_FC)
      continue;
    if (buf[i + 2] != (uint8_t)(words * 2))
      continue;

    uint16_t rx_crc =
        ((uint16_t)buf[i + expected - 1] << 8) | buf[i + expected - 2];
    uint16_t calc_crc = mb_crc16(&buf[i], expected - 2);
    if (rx_crc != calc_crc) {
      ESP_LOGW(TAG, "MB CRC mismatch at offset %d (rx=0x%04x calc=0x%04x)", i,
               rx_crc, calc_crc);
      continue;
    }

    memcpy(out, &buf[i + 3], words * 2);
    return true;
  }
  return false;
}

static bool mb_read_raw_try(uint16_t reg_3xxxx, uint16_t words, uint8_t *out,
                            size_t out_sz) {
  if (!out || out_sz < (size_t)(words * 2))
    return false;

  uint16_t addr = reg_3xxxx - 30001;
  uint8_t req[8] = {MB_SLAVE_ID,
                    MB_FC,
                    (uint8_t)(addr >> 8),
                    (uint8_t)(addr & 0xFF),
                    (uint8_t)(words >> 8),
                    (uint8_t)(words & 0xFF),
                    0,
                    0};
  uint16_t crc = mb_crc16(req, 6);
  req[6] = (uint8_t)(crc & 0xFF);
  req[7] = (uint8_t)(crc >> 8);

  if (!s_modbus_mutex ||
      xSemaphoreTake(s_modbus_mutex, pdMS_TO_TICKS(2000)) != pdTRUE) {
    ESP_LOGW(TAG, "MB mutex timeout");
    return false;
  }

  vTaskDelay(pdMS_TO_TICKS(20));

  uart_flush_input(RS485_UART_NUM);
  gpio_set_level(RS485_EN_PIN, 1);
  uart_write_bytes(RS485_UART_NUM, (const char *)req, 8);
  uart_wait_tx_done(RS485_UART_NUM, pdMS_TO_TICKS(200));
  gpio_set_level(RS485_EN_PIN, 0);

  vTaskDelay(pdMS_TO_TICKS(50));

  uint8_t buf[64];
  int got = 0;
  int expected = 5 + (words * 2);
  uint64_t deadline = esp_timer_get_time() + 500000ULL;

  while (got < (int)sizeof(buf) && esp_timer_get_time() < deadline) {
    int n = uart_read_bytes(RS485_UART_NUM, buf + got, (int)sizeof(buf) - got,
                            pdMS_TO_TICKS(20));
    if (n > 0) {
      got += n;
      if (got >= expected && mb_find_valid_frame(buf, got, words, out)) {
        xSemaphoreGive(s_modbus_mutex);
        return true;
      }
    }
  }

  xSemaphoreGive(s_modbus_mutex);

  if (got <= 0) {
    ESP_LOGW(TAG, "MB TIMEOUT slave=0x%02X reg=%u", MB_SLAVE_ID, addr);
  } else {
    ESP_LOGW(TAG, "MB no valid frame in %d bytes (slave=0x%02X reg=%u)", got,
             MB_SLAVE_ID, addr);
  }
  return false;
}

static float mb_read_reg1(uint16_t reg_3xxxx, float scale) {
  uint8_t data[2] = {0};
  if (!mb_read_raw_try(reg_3xxxx, 1, data, sizeof(data)))
    return -1.0f;
  uint16_t raw = ((uint16_t)data[0] << 8) | data[1];
  return (float)raw * scale;
}

static float mb_read_reg2(uint16_t reg_3xxxx, float scale) {
  uint8_t data[4] = {0};
  if (!mb_read_raw_try(reg_3xxxx, 2, data, sizeof(data)))
    return -1.0f;
  uint32_t raw = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                 ((uint32_t)data[2] << 8) | (uint32_t)data[3];
  return (float)raw * scale;
}

static void update_switch_faults(float current);
static void relay_on(void);
static void relay_off(void);

static void update_latch_load(float current) {
  if (current < 0.0f)
    return;
  s_latch_load_above_threshold = (current >= LATCH_LOAD_THRESHOLD_A);
  bool low_reading = s_relay_on && (current < LATCH_LOAD_THRESHOLD_A);
  s_latch_low_confirmed = low_reading && s_latch_low_reading_pending;
  s_latch_low_reading_pending = low_reading;
}

static void update_fault_measurements(float voltage, float current) {
  if (voltage >= 0.0f) {
    s_fault_voltage = voltage;
    if (voltage > 0.0f) {
      s_zero_voltage_polls = 0;
      s_ac_mains_failed = false;
    } else if (s_zero_voltage_polls < FAULT_PFl_ZERO_POLLS) {
      s_zero_voltage_polls++;
      if (s_zero_voltage_polls == FAULT_PFl_ZERO_POLLS)
        s_ac_mains_failed = true;
    }
  }
  if (current >= 0.0f) {
    s_fault_current = current;
  }
}

static void modbus_detect_if_needed(void) {
  uint64_t now = esp_timer_get_time();
  if ((now - s_last_modbus_detect_us) < 2000ULL * 1000ULL)
    return;
  s_last_modbus_detect_us = now;

  float rv = mb_read_reg1(REG_VOLTAGE, 0.1f);
  float ri = mb_read_reg1(REG_CURRENT, 0.01f);
  update_latch_load(ri);
  update_switch_faults(ri);
  update_fault_measurements(rv, ri);

  if (rv >= 0.0f) {
    s_cached_rv = clamp_non_negative(rv);
    if (ri >= 0.0f) {
      s_cached_ri = clamp_non_negative(ri);
    }
    bool just_came_online = !s_modbus_online;
    if (just_came_online) {
      ESP_LOGI(TAG, "Modbus back online V=%.1f I=%.2f", s_cached_rv,
               s_cached_ri);
    }
    s_modbus_online = true;
    s_modbus_offline_count = 0;
    s_cache_valid = true;

    if (just_came_online) {
      s_force_telemetry = true;
    }
  } else {
    s_modbus_offline_count++;
    if (s_modbus_offline_count > MODBUS_OFFLINE_COUNT_MAX)
      s_modbus_offline_count = MODBUS_OFFLINE_COUNT_MAX;
    if (s_modbus_offline_count >= MODBUS_OFFLINE_DEBOUNCE) {
      s_modbus_online = false;
    }
  }
}

static void check_and_run_calibration(void) {
  if (s_is_calibrated || s_nwsl <= 0)
    return;
  if (!s_relay_on)
    return;
  if (!s_modbus_online || !s_cache_valid)
    return;

  float current = s_cached_ri;
  float rkw_read = mb_read_reg1(REG_KW, 0.001f);
  float active_power_watts = rkw_read >= 0.0f ? (rkw_read * 1000.0f) : 0.0f;

  if (active_power_watts < 1.0f && current < 0.02f) {
    s_current_became_positive_at_us = 0;
    return;
  }

  if (s_current_became_positive_at_us == 0) {
    s_current_became_positive_at_us = esp_timer_get_time();
    return;
  }

  uint64_t now_us = esp_timer_get_time();
  if ((now_us - s_current_became_positive_at_us) < 15ULL * 1000ULL * 1000ULL) {
    return;
  }

  s_calib_a = current / (float)s_nwsl;
  s_is_calibrated = true;
  save_light_logic_to_nvs();
  ESP_LOGI(TAG,
           "Calibration complete: A = %.3f A per light based on current I = "
           "%.2f A",
           s_calib_a, current);
}

/* ========================================================================== */
/* Relay (active-low dual-coil latch)                                         */
/* ========================================================================== */
static void relay_on(void) {
  if (s_relay_mutex &&
      xSemaphoreTake(s_relay_mutex, pdMS_TO_TICKS(1000)) != pdTRUE) {
    ESP_LOGW(TAG, "relay_on: mutex timeout");
    return;
  }
  gpio_set_level(RELAY_RESET_PIN, 1);
  gpio_set_level(RELAY_SET_PIN, 0);
  vTaskDelay(pdMS_TO_TICKS(200));
  gpio_set_level(RELAY_SET_PIN, 1);
  s_relay_on = true;
  s_relay_turned_on_at_us = esp_timer_get_time();
  s_current_became_positive_at_us = esp_timer_get_time();
  s_latch_low_reading_pending = false;
  s_latch_low_confirmed = false;
  s_force_telemetry = true;
  if (s_relay_mutex)
    xSemaphoreGive(s_relay_mutex);
  ESP_LOGI(TAG, "Relay ON");
}

static void relay_off(void) {
  if (s_relay_mutex &&
      xSemaphoreTake(s_relay_mutex, pdMS_TO_TICKS(1000)) != pdTRUE) {
    ESP_LOGW(TAG, "relay_off: mutex timeout");
    return;
  }
  gpio_set_level(RELAY_SET_PIN, 1);
  gpio_set_level(RELAY_RESET_PIN, 0);
  vTaskDelay(pdMS_TO_TICKS(200));
  gpio_set_level(RELAY_RESET_PIN, 1);
  s_relay_on = false;
  s_relay_turned_on_at_us = 0;
  s_current_became_positive_at_us = 0;
  s_latch_low_reading_pending = false;
  s_latch_low_confirmed = false;
  s_force_telemetry = true;
  if (s_relay_mutex)
    xSemaphoreGive(s_relay_mutex);
  ESP_LOGI(TAG, "Relay OFF");
}

/* ========================================================================== */
/* Sun relay — ON between sunset and sunrise (night window)                   */
/* ========================================================================== */
#define RELAY_OVERRIDE_SECS 3600 /* 1 hour manual override window */
static time_t s_relay_override_until = 0;

void relay_set_manual_override(void) {
  s_relay_override_until = time(NULL) + RELAY_OVERRIDE_SECS;
  ESP_LOGI(TAG, "Sun relay: manual override active for %d s",
           RELAY_OVERRIDE_SECS);
}

static void revert_to_auto_schedule(const char *reason) {
  s_custom_schedule_active = false;
  s_mode_server = false;
  s_custom_set_day = -1;
  s_custom_set_mon = -1;
  s_custom_set_year = -1;

  if (s_gps.loc_valid) {
    int sr = calc_sun_minutes(true);
    int ss = calc_sun_minutes(false);
    if (sr >= 0 && ss >= 0) {
      s_gps_sunrise_min = sr;
      s_gps_sunset_min = ss;
    }
  }

  if (s_gps_sunrise_min >= 0 && s_gps_sunset_min >= 0) {
    s_sunrise_min = s_gps_sunrise_min;
    s_sunset_min = s_gps_sunset_min;
    s_solar_valid = true;
  } else {
    s_solar_valid = (s_sunrise_min >= 0 && s_sunset_min >= 0);
  }

  solar_save_to_nvs();
  s_pending_sun_check = true;
  s_force_telemetry = true;

  ESP_LOGI(TAG,
           "Sun relay: reverted to AUTO (%s) -> sunrise=%02d:%02d, "
           "sunset=%02d:%02d",
           reason ? reason : "auto",
           s_sunrise_min >= 0 ? s_sunrise_min / 60 : -1,
           s_sunrise_min >= 0 ? s_sunrise_min % 60 : -1,
           s_sunset_min >= 0 ? s_sunset_min / 60 : -1,
           s_sunset_min >= 0 ? s_sunset_min % 60 : -1);
}

static bool is_night_window(void) {
  if (!s_solar_valid)
    return false;
  time_t now_t = time(NULL);
  bool is_time_valid = s_gps.time_valid || (now_t > 1700000000LL);
  if (!is_time_valid)
    return false;

  time_t local_t = now_t + IST_GMT_OFFSET_SEC;
  struct tm lt = {0};
  gmtime_r(&local_t, &lt);
  int cur_min = lt.tm_hour * 60 + lt.tm_min;

  int sr = s_sunrise_min;
  int ss = s_sunset_min;
  if (sr < 0 || ss < 0)
    return false;

  if (ss > sr) {
    return (cur_min >= ss || cur_min < sr);
  } else {
    return (cur_min >= ss && cur_min < sr);
  }
}

static void sun_relay_update(void) {
  if (time(NULL) < s_relay_override_until)
    return;

  static bool s_gps_sync_processed = false;
  bool bypass_throttle = s_pending_sun_check;
  s_pending_sun_check = false;

  time_t now_epoch = time(NULL);
  bool is_time_valid = s_gps.time_valid || (now_epoch > 1700000000LL);

  if (s_custom_schedule_active && is_time_valid) {
    time_t local_t = now_epoch + IST_GMT_OFFSET_SEC;
    time_t op_t = local_t - (8 * 3600);
    struct tm op_tm = {0};
    gmtime_r(&op_t, &op_tm);

    if (s_custom_set_day < 0) {
      s_custom_set_day = op_tm.tm_mday;
      s_custom_set_mon = op_tm.tm_mon;
      s_custom_set_year = op_tm.tm_year;
      solar_save_to_nvs();
      ESP_LOGI(TAG,
               "Sun relay: custom schedule set date initialized to "
               "%02d-%02d-%04d",
               s_custom_set_day, s_custom_set_mon + 1, s_custom_set_year + 1900);
    } else if (op_tm.tm_mday != s_custom_set_day ||
               op_tm.tm_mon != s_custom_set_mon ||
               op_tm.tm_year != s_custom_set_year) {
      revert_to_auto_schedule("operational day rollover");
      bypass_throttle = true;
    }
  }

  if (s_custom_schedule_active && is_time_valid && s_sunrise_min >= 0) {
    time_t local_t = now_epoch + IST_GMT_OFFSET_SEC;
    struct tm lt = {0};
    gmtime_r(&local_t, &lt);
    int cur_min = lt.tm_hour * 60 + lt.tm_min;
    int ss = s_sunset_min;
    bool past_sunrise_daytime = (ss > s_sunrise_min)
                                    ? (cur_min >= s_sunrise_min && cur_min < ss)
                                    : (cur_min >= s_sunrise_min);
    if (past_sunrise_daytime) {
      revert_to_auto_schedule("past custom sunrise");
      bypass_throttle = true;
    }
  }

  if (is_time_valid) {
    if (!s_gps_sync_processed) {
      bypass_throttle = true;
      s_gps_sync_processed = true;
      ESP_LOGI(TAG, "Sun relay: time sync detected — immediate check");
    }
  } else {
    s_gps_sync_processed = false;
  }

  static uint64_t s_last_check_us = 0;
  uint64_t now_us = esp_timer_get_time();

  if (!bypass_throttle && !s_custom_schedule_active && s_last_check_us != 0 &&
      (now_us - s_last_check_us) < (60ULL * 1000ULL * 1000ULL)) {
    return;
  }
  s_last_check_us = now_us;

  if (!s_solar_valid || !is_time_valid)
    return;

  bool should_be_on = is_night_window();
  if (should_be_on && !s_relay_on) {
    ESP_LOGI(TAG, "Sun relay: sunset window active — turning relay ON");
    relay_on();
  } else if (!should_be_on && s_relay_on) {
    ESP_LOGI(TAG, "Sun relay: sunrise window reached — turning relay OFF");
    relay_off();
    if (s_custom_schedule_active) {
      revert_to_auto_schedule("sunrise event");
    }
  }
}

/* ========================================================================== */
/* GPS                                                                        */
/* ========================================================================== */
static double nmea_to_deg(const char *v, char h) {
  if (!v || !*v)
    return 0.0;
  double raw = atof(v);
  int deg = (int)(raw / 100.0);
  double out = (double)deg + (raw - deg * 100.0) / 60.0;
  if (h == 'S' || h == 'W')
    out = -out;
  return out;
}

static bool parse_hhmmss(const char *s, int *hh, int *mm, int *ss) {
  if (!s || strlen(s) < 6)
    return false;
  *hh = (s[0] - '0') * 10 + (s[1] - '0');
  *mm = (s[2] - '0') * 10 + (s[3] - '0');
  *ss = (s[4] - '0') * 10 + (s[5] - '0');
  return true;
}

static bool parse_ddmmyy(const char *s, int *dd, int *mm, int *yy) {
  if (!s || strlen(s) < 6)
    return false;
  *dd = (s[0] - '0') * 10 + (s[1] - '0');
  *mm = (s[2] - '0') * 10 + (s[3] - '0');
  *yy = 2000 + (s[4] - '0') * 10 + (s[5] - '0');
  return true;
}

static int nmea_fields(char *s, char **f, int max) {
  if (!s || !f || max <= 0)
    return 0;
  int n = 0;
  f[n++] = s;
  for (char *p = s; *p && n < max; p++)
    if (*p == ',') {
      *p = '\0';
      f[n++] = p + 1;
    }
  return n;
}

static void gps_parse_line(const char *line) {
  if (!line || line[0] != '$')
    return;
  char buf[128] = {0};
  strncpy(buf, line, 127);
  char *star = strchr(buf, '*');
  if (star)
    *star = '\0';
  char *tok[24] = {0};
  int n = nmea_fields(buf, tok, 24);
  if (n < 2)
    return;
  if (strlen(tok[0]) >= 6 && !strcmp(tok[0] + 3, "RMC")) {
    if (n < 10)
      return;
    if (tok[2] && tok[2][0] == 'A' && !s_location_from_server) {
      s_gps.lat = nmea_to_deg(tok[3], tok[4] ? tok[4][0] : 'N');
      s_gps.lon = nmea_to_deg(tok[5], tok[6] ? tok[6][0] : 'E');
      s_gps.loc_valid = true;
    }
    int hh, mm, ss, dd, mo, yy;
    if (parse_hhmmss(tok[1], &hh, &mm, &ss) &&
        parse_ddmmyy(tok[9], &dd, &mo, &yy)) {
      s_gps.hour = hh;
      s_gps.minute = mm;
      s_gps.second = ss;
      s_gps.day = dd;
      s_gps.month = mo;
      s_gps.year = yy;
      s_gps.time_valid = (yy > 2023);
    }
  } else if (strlen(tok[0]) >= 6 && !strcmp(tok[0] + 3, "GGA")) {
    if (n < 7)
      return;
    if (tok[6] && atoi(tok[6]) > 0 && !s_location_from_server) {
      s_gps.lat = nmea_to_deg(tok[2], tok[3] ? tok[3][0] : 'N');
      s_gps.lon = nmea_to_deg(tok[4], tok[5] ? tok[5][0] : 'E');
      s_gps.loc_valid = true;
    }
    if (!s_gps.time_valid && tok[1] && strlen(tok[1]) >= 6) {
      int hh, mm, ss;
      if (parse_hhmmss(tok[1], &hh, &mm, &ss)) {
        s_gps.hour = hh;
        s_gps.minute = mm;
        s_gps.second = ss;
        if (s_gps.year > 2023)
          s_gps.time_valid = true;
      }
    }
  }
}

static void gps_poll_uart(void) {
  uint8_t ch;
  while (uart_read_bytes(GPS_UART_NUM, &ch, 1, 0) == 1) {
    if (ch == '\r')
      continue;
    if (ch == '\n') {
      s_gps_line[s_gps_line_len] = '\0';
      if (s_gps_line_len > 6) {
        static uint64_t last_print_us = 0;
        uint64_t now = esp_timer_get_time();
        if ((now - last_print_us) > 5000000ULL) {
          ESP_LOGI(TAG, "GPS RAW: %s", s_gps_line);
          last_print_us = now;
        }
        gps_parse_line(s_gps_line);
      }
      s_gps_line_len = 0;
      continue;
    }
    if (s_gps_line_len < (int)sizeof(s_gps_line) - 1)
      s_gps_line[s_gps_line_len++] = (char)ch;
    else
      s_gps_line_len = 0;
  }
}

static int64_t days_from_civil(int y, unsigned m, unsigned d) {
  y -= m <= 2;
  int era = (y >= 0 ? y : y - 399) / 400;
  unsigned yoe = (unsigned)(y - era * 400);
  unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + (int64_t)doe - 719468;
}

static void sync_time_from_gps(void) {
  if (!s_gps.time_valid)
    return;
  static uint64_t s_last_sync_us = 0;
  uint64_t now_us = esp_timer_get_time();
  if (s_last_sync_us != 0 &&
      (now_us - s_last_sync_us) < 10ULL * 1000ULL * 1000ULL)
    return;
  s_last_sync_us = now_us;

  int64_t days =
      days_from_civil(s_gps.year, (unsigned)s_gps.month, (unsigned)s_gps.day);
  int64_t sec =
      days * 86400LL + s_gps.hour * 3600 + s_gps.minute * 60 + s_gps.second;
  struct timeval tv = {.tv_sec = sec, .tv_usec = 0};
  settimeofday(&tv, NULL);
}

static const double PI2 = 3.14159265358979323846;
static int calc_sun_minutes(bool sunrise) {
  if (!s_gps.loc_valid)
    return -1;
  time_t now = time(NULL);
  time_t local_t = now + IST_GMT_OFFSET_SEC;
  struct tm t = {0};
  gmtime_r(&local_t, &t);
  if ((t.tm_year + 1900) < 2023)
    return -1;
  int N = t.tm_yday + 1;
  double lh = s_gps.lon / 15.0;
  double T = sunrise ? N + ((6.0 - lh) / 24.0) : N + ((18.0 - lh) / 24.0);
  double M = (0.9856 * T) - 3.289;
  double L = fmod(M + (1.916 * sin(M * PI2 / 180.0)) +
                      (0.020 * sin(2 * M * PI2 / 180.0)) + 282.634 + 360.0,
                  360.0);
  double RA = atan(0.91764 * tan(L * PI2 / 180.0)) * 180.0 / PI2;
  RA = fmod(RA + 360.0, 360.0);
  double Lquadrant = floor(L / 90.0) * 90.0;
  double RAquadrant = floor(RA / 90.0) * 90.0;
  RA = RA + (Lquadrant - RAquadrant);
  RA = RA / 15.0;
  double sinD = 0.39782 * sin(L * PI2 / 180.0);
  double cosD = cos(asin(sinD));
  double cosH =
      (cos(90.833 * PI2 / 180.0) - sinD * sin(s_gps.lat * PI2 / 180.0)) /
      (cosD * cos(s_gps.lat * PI2 / 180.0));
  if (cosH > 1 || cosH < -1)
    return -1;
  double H =
      sunrise ? (360.0 - acos(cosH) * 180.0 / PI2) : (acos(cosH) * 180.0 / PI2);
  H /= 15.0;
  double UT = fmod(H + RA - (0.06571 * T) - 6.622 - lh + 48.0, 24.0);
  int m = ((int)(UT * 60.0) + (IST_GMT_OFFSET_SEC / 60)) % 1440;
  if (m < 0)
    m += 1440;
  return m;
}

static void format_hhmm(int m, char *out, size_t sz) {
  if (m < 0) {
    snprintf(out, sz, "--:--");
    return;
  }
  snprintf(out, sz, "%02d:%02d", m / 60, m % 60);
}

static void solar_load_from_nvs(void) {
  nvs_handle_t h;
  if (nvs_open("solar_data", NVS_READONLY, &h) != ESP_OK)
    return;
  nvs_get_i32(h, "sr_min", (int32_t *)&s_sunrise_min);
  nvs_get_i32(h, "ss_min", (int32_t *)&s_sunset_min);
  nvs_get_i32(h, "gps_sr_min", (int32_t *)&s_gps_sunrise_min);
  nvs_get_i32(h, "gps_ss_min", (int32_t *)&s_gps_sunset_min);
  uint8_t cust_act = 0;
  nvs_get_u8(h, "cust_active", &cust_act);
  s_custom_schedule_active = (cust_act == 1);
  nvs_get_i32(h, "cust_set_day", (int32_t *)&s_custom_set_day);
  nvs_get_i32(h, "cust_set_mon", (int32_t *)&s_custom_set_mon);
  nvs_get_i32(h, "cust_set_yr", (int32_t *)&s_custom_set_year);
  s_mode_server = s_custom_schedule_active;

  uint8_t loc_srv = 0;
  nvs_get_u8(h, "loc_from_srv", &loc_srv);
  s_location_from_server = (loc_srv == 1);

  size_t lsz = sizeof(double), osz = sizeof(double);
  double lat = 0.0, lon = 0.0;
  if (nvs_get_blob(h, "lat", &lat, &lsz) == ESP_OK &&
      nvs_get_blob(h, "lng", &lon, &osz) == ESP_OK) {
    s_gps.lat = lat;
    s_gps.lon = lon;
    s_gps.loc_valid = true;
    s_gps_locked_once = true;
  }
  nvs_close(h);
  s_solar_valid = (s_sunrise_min >= 0 && s_sunset_min >= 0);
  ESP_LOGI(TAG,
           "Loaded solar config: sr_min=%d, ss_min=%d, gps_sr=%d, gps_ss=%d, "
           "cust_active=%d, mode_server=%d, lat=%.6f, lon=%.6f, "
           "loc_from_srv=%d",
           s_sunrise_min, s_sunset_min, s_gps_sunrise_min, s_gps_sunset_min,
           s_custom_schedule_active, s_mode_server, s_gps.lat, s_gps.lon,
           s_location_from_server);
}

static void solar_save_to_nvs(void) {
  nvs_handle_t h;
  if (nvs_open("solar_data", NVS_READWRITE, &h) != ESP_OK)
    return;
  nvs_set_i32(h, "sr_min", s_sunrise_min);
  nvs_set_i32(h, "ss_min", s_sunset_min);
  nvs_set_i32(h, "gps_sr_min", s_gps_sunrise_min);
  nvs_set_i32(h, "gps_ss_min", s_gps_sunset_min);
  nvs_set_u8(h, "cust_active", s_custom_schedule_active ? 1 : 0);
  nvs_set_i32(h, "cust_set_day", s_custom_set_day);
  nvs_set_i32(h, "cust_set_mon", s_custom_set_mon);
  nvs_set_i32(h, "cust_set_yr", s_custom_set_year);
  nvs_set_u8(h, "mode_server", s_mode_server ? 1 : 0);
  nvs_set_blob(h, "lat", &s_gps.lat, sizeof(s_gps.lat));
  nvs_set_blob(h, "lng", &s_gps.lon, sizeof(s_gps.lon));
  nvs_set_u8(h, "loc_from_srv", s_location_from_server ? 1 : 0);
  nvs_commit(h);
  nvs_close(h);
}

static void nvs_save_battery_mode(bool in_battery) {
  nvs_handle_t h;
  if (nvs_open(NVS_NAMESPACE, NVS_READWRITE, &h) != ESP_OK)
    return;
  nvs_set_u8(h, "bat_mode", (uint8_t)in_battery);
  nvs_commit(h);
  nvs_close(h);
}

static bool nvs_load_battery_mode(void) {
  nvs_handle_t h;
  if (nvs_open(NVS_NAMESPACE, NVS_READONLY, &h) != ESP_OK)
    return false;
  uint8_t v = 0;
  nvs_get_u8(h, "bat_mode", &v);
  nvs_close(h);
  return (v == 1);
}

static void gps_solar_update(void) {
  gps_poll_uart();
  if (!s_gps.loc_valid)
    return;
  if (!s_gps_locked_once) {
    s_gps_locked_once = true;
    ESP_LOGI(TAG, "GPS fix: lat=%.6f lon=%.6f", s_gps.lat, s_gps.lon);
  }
  sync_time_from_gps();

  bool force_recalc = false;
  if (s_pending_gps_reacquire) {
    s_pending_gps_reacquire = false;
    force_recalc = true;
    ESP_LOGI(TAG, "GPS re-acquired after server revert: lat=%.6f lon=%.6f",
             s_gps.lat, s_gps.lon);
  }

  static uint64_t s_last_solar_calc_us = 0;
  uint64_t now_us = esp_timer_get_time();
  if (!force_recalc && s_last_solar_calc_us != 0 &&
      (now_us - s_last_solar_calc_us) < (5ULL * 60ULL * 1000ULL * 1000ULL))
    return;

  int sr = calc_sun_minutes(true), ss = calc_sun_minutes(false);
  if (sr >= 0 && ss >= 0) {
    s_last_solar_calc_us = now_us;

    bool changed = (sr != s_gps_sunrise_min || ss != s_gps_sunset_min);
    s_gps_sunrise_min = sr;
    s_gps_sunset_min = ss;
    if (!s_custom_schedule_active) {
      if (s_sunrise_min != sr || s_sunset_min != ss || !s_solar_valid ||
          s_mode_server) {
        changed = true;
      }
      s_sunrise_min = sr;
      s_sunset_min = ss;
      s_mode_server = false;
      s_solar_valid = true;
    }
    if (changed || force_recalc) {
      solar_save_to_nvs();
      char srs[8], sss[8];
      format_hhmm(sr, srs, sizeof(srs));
      format_hhmm(ss, sss, sizeof(sss));
      ESP_LOGI(TAG, "Solar times updated from GPS: sunrise=%s sunset=%s (IST)",
               srs, sss);
    }

    if (force_recalc) {
      s_pending_sun_check = true;
      s_force_telemetry = true;
    }
  }
}

/* ========================================================================== */
/* Power-failure logic — dual-signal state machine                            */
/* ========================================================================== */
static void send_power_event_mqtt(const char *event, const char *source) {
  if (!s_device_mqtt_client || !s_device_mqtt_connected)
    return;
  char topic[80];
  snprintf(topic, sizeof(topic), "dt/%s", s_imei);
  char payload[256];
  snprintf(payload, sizeof(payload),
           "{\"Ime no\":\"%s\",\"power_event\":\"%s\""
           ",\"power_source\":\"%s\",\"status\":\"NOTIFICATION\"}",
           s_imei, event, source);
  esp_mqtt_client_publish(s_device_mqtt_client, topic, payload, 0, 1, 0);
}

static void switch_to_battery(const char *reason, float rv) {
  gpio_set_level(POWER_RELAY_PIN, 1);
  s_is_battery_mode = true;
  s_cached_rv = 0.0f;
  s_cached_ri = 0.0f;
  s_fault_voltage = 0.0f;
  s_ac_mains_failed = true;
  s_zero_voltage_polls = FAULT_PFl_ZERO_POLLS;
  if (!s_fault[FIDX_PFl].active) {
    if (publish_fault("PFl", true)) {
      s_fault[FIDX_PFl].last_publish_us = esp_timer_get_time();
    }
    s_fault[FIDX_PFl].active = true;
  }
  nvs_save_battery_mode(true);
  s_force_telemetry = false;
  ESP_LOGW(TAG, "BATTERY MODE [%s] V=%.1f", reason, rv);
  send_power_event_mqtt("POWER_FAILURE_SWITCHED_TO_BATTERY", "BATTERY");
  publish_telemetry_now();
}

static void switch_to_ac(float rv) {
  gpio_set_level(POWER_RELAY_PIN, 0);
  s_is_battery_mode = false;
  s_low_volt_buffer = 0;
  s_ac_mains_failed = false;
  s_zero_voltage_polls = 0;
  if (s_fault[FIDX_PFl].active) {
    if (publish_fault("PFl", false)) {
      s_fault[FIDX_PFl].last_publish_us = esp_timer_get_time();
    }
    s_fault[FIDX_PFl].active = false;
  }
  nvs_save_battery_mode(false);
  s_force_telemetry = false;
  ESP_LOGI(TAG, "AC RESTORED V=%.1f", rv);
  send_power_event_mqtt("AC_POWER_RESTORED", "AC_ADAPTER");
  publish_telemetry_now();
}

static void update_power_failure_logic(float rv) {
  uint64_t now = esp_timer_get_time();
  if ((now - s_last_power_check_us) < POWER_CHECK_INTERVAL_US)
    return;
  s_last_power_check_us = now;

  if (!s_is_battery_mode) {
    if (s_modbus_online) {
      if (rv < VOLTAGE_DEAD_THRESH) {
        if (++s_low_volt_buffer >= LOW_VOLT_DEBOUNCE)
          switch_to_battery("LOW_VOLTAGE", rv);
      } else {
        s_low_volt_buffer = 0;
      }
    }
    if (!s_modbus_online && s_modbus_offline_count >= MODBUS_DEAD_FOR_BATTERY) {
      switch_to_battery("METER_OFFLINE", rv);
    }
  } else {
    if (s_modbus_online && rv > VOLTAGE_DEAD_THRESH) {
      switch_to_ac(rv);
    }
  }
}

/* ========================================================================== */
/* OTA — AWS IoT Jobs + esp_https_ota                                         */
/* ========================================================================== */
static void ota_report_status(const char *job_id, const char *status,
                              const char *step, const char *fail_code,
                              const char *fail_desc) {
  if (!s_device_mqtt_client || !s_device_mqtt_connected)
    return;
  char topic[160];
  snprintf(topic, sizeof(topic), "$aws/things/%s/jobs/%s/update", s_imei,
           job_id);

  cJSON *root = cJSON_CreateObject();
  cJSON_AddStringToObject(root, "status", status);
  cJSON_AddStringToObject(root, "clientToken", s_imei);

  cJSON *det = cJSON_AddObjectToObject(root, "statusDetails");
  if (step)
    cJSON_AddStringToObject(det, "step", step);
  if (fail_code)
    cJSON_AddStringToObject(det, "failureCode", fail_code);
  if (fail_desc)
    cJSON_AddStringToObject(det, "error", fail_desc);

  char *p = cJSON_PrintUnformatted(root);
  if (p) {
    esp_mqtt_client_publish(s_device_mqtt_client, topic, p, 0, 1, 0);
    ESP_LOGI(TAG, "OTA job %s → %s", job_id, status);
    free(p);
  }
  cJSON_Delete(root);
}

static void ota_flash_task(void *arg) {
  ota_params_t *params = (ota_params_t *)arg;
  if (!params) {
    vTaskDelete(NULL);
    return;
  }

  ota_report_status(params->job_id, "IN_PROGRESS", "DOWNLOADING", NULL, NULL);
  ESP_LOGI(TAG, "OTA: downloading %s", params->url);

  esp_http_client_config_t http_cfg = {
      .url = params->url,
      .crt_bundle_attach = esp_crt_bundle_attach,
      .timeout_ms = 60000,
      .keep_alive_enable = true,
      .buffer_size = 2048,
      .buffer_size_tx = 2048,
  };
  esp_https_ota_config_t ota_cfg = {.http_config = &http_cfg};

  esp_err_t err = esp_https_ota(&ota_cfg);

  if (err == ESP_OK) {
    ota_report_status(params->job_id, "SUCCEEDED", NULL, NULL, NULL);
    ESP_LOGI(TAG, "OTA succeeded — rebooting in 2 s");
    free(params);
    vTaskDelay(pdMS_TO_TICKS(2000));
    esp_restart();
  } else {
    const char *code = (err == ESP_ERR_NO_MEM)        ? "INSUFFICIENT_SPACE"
                       : (err == ESP_ERR_INVALID_ARG) ? "DOWNLOAD_FAILED"
                                                      : "FLASH_FAILED";
    ESP_LOGE(TAG, "OTA failed: %s (%d)", code, err);
    ota_report_status(params->job_id, "FAILED", NULL, code,
                      esp_err_to_name(err));
  }
  free(params);
  vTaskDelete(NULL);
}

/* ========================================================================== */
/* Fault publishing — General Faults (OV, UV, OL, PFl, DO, SONF, SOFF)        */
/* ========================================================================== */
static bool publish_fault(const char *code, bool active) {
  if (!s_device_mqtt_client || !s_device_mqtt_connected) {
    ESP_LOGW(TAG, "Fault %s active=%d NOT published (MQTT disconnected)", code,
             active);
    return false;
  }
  char topic[80];
  snprintf(topic, sizeof(topic), "evt/%s/fault", s_imei);
  cJSON *root = cJSON_CreateObject();
  cJSON_AddStringToObject(root, "alarmCode", code);
  cJSON_AddBoolToObject(root, "active", active);
  char *p = cJSON_PrintUnformatted(root);
  bool ok = false;
  if (p) {
    int mid =
        esp_mqtt_client_publish(s_device_mqtt_client, topic, p, 0, 1, 0);
    ok = (mid >= 0);
    ESP_LOGI(TAG, "Fault %s active=%d published mid=%d", code, active, mid);
    free(p);
  }
  cJSON_Delete(root);
  return ok;
}

static void update_switch_faults(float current) {
  if (current < 0.0f)
    return;

  bool sonf = s_relay_on && current < LATCH_LOAD_THRESHOLD_A &&
              (s_latch_low_confirmed || s_fault[FIDX_SONF].active);
  bool soff = !s_relay_on && s_latch_load_above_threshold;

  if (sonf != s_fault[FIDX_SONF].active) {
    s_fault[FIDX_SONF].active = sonf;
    publish_fault("SONF", sonf);
  }
  if (soff != s_fault[FIDX_SOFF].active) {
    s_fault[FIDX_SOFF].active = soff;
    publish_fault("SOFF", soff);
  }
}

static void check_and_publish_faults(float rv, float ri) {
  uint64_t now_us = esp_timer_get_time();
  bool sync_now = s_force_fault_sync && s_device_mqtt_connected;

#define CHK(idx, code, has_sample, cond)                                       \
  do {                                                                         \
    bool _now = (has_sample) ? (cond) : s_fault[idx].active;                   \
    bool _changed = (_now != s_fault[idx].active);                             \
    bool _cooled = (s_fault[idx].last_publish_us == 0) ||                      \
                   ((now_us - s_fault[idx].last_publish_us) >=                 \
                    FAULT_COOLDOWN_US);                                        \
    if ((sync_now && (has_sample)) || (_changed && _cooled)) {                 \
      if (publish_fault(code, _now)) {                                         \
        s_fault[idx].active = _now;                                            \
        s_fault[idx].last_publish_us = now_us;                                 \
      } else {                                                                 \
        s_fault[idx].active = _now;                                            \
      }                                                                        \
    }                                                                          \
  } while (0)

  /* Door sensor is always readable regardless of Modbus state */
  {
    bool do_now = (gpio_get_level(DOOR_PIN) == 0);
    if (sync_now || do_now != s_fault[FIDX_DO].active) {
      if (publish_fault("DO", do_now)) {
        s_fault[FIDX_DO].last_publish_us = now_us;
      }
      s_fault[FIDX_DO].active = do_now;
    }
  }

  CHK(FIDX_PFl, "PFl", (rv >= 0.0f), s_ac_mains_failed);
  CHK(FIDX_OV, "OV", (rv >= 0.0f), rv > FAULT_OV_THRESH);
  CHK(FIDX_UV, "UV", (rv >= 0.0f),
      (!s_ac_mains_failed && !s_is_battery_mode && rv > 0.0f &&
       rv < FAULT_UV_THRESH));
  CHK(FIDX_OL, "OL", (ri >= 0.0f), ri > FAULT_OL_THRESH);

  if (sync_now) {
    if (rv < 0.0f) {
      publish_fault("PFl", s_fault[FIDX_PFl].active);
    }
    publish_fault("SONF", s_fault[FIDX_SONF].active);
    publish_fault("SOFF", s_fault[FIDX_SOFF].active);
    if (rv >= 0.0f && ri >= 0.0f) {
      s_force_fault_sync = false;
      ESP_LOGI(TAG, "Fault synchronization to Cloud complete.");
    }
  }
#undef CHK
}

static int build_fault_code(void) {
  int code = 0;
  for (int i = 0; i < FIDX_MAX; i++) {
    if (s_fault[i].active)
      code |= (1 << i);
  }
  return code;
}

/* ========================================================================== */
/* Aligned telemetry helpers                                                  */
/* ========================================================================== */
static time_t next_quarter_hour_epoch(void) {
  time_t now = time(NULL);
  time_t slot = (now / 900) * 900;
  return slot + 900;
}

/* ========================================================================== */
/* Telemetry                                                                  */
/* ========================================================================== */
static void iso_time_utc(char *out, size_t sz) {
  time_t now = time(NULL);
  struct tm t = {0};
  gmtime_r(&now, &t);
  strftime(out, sz, "%Y-%m-%dT%H:%M:%SZ", &t);
}

static void publish_telemetry_now(void) {
  if (!s_device_mqtt_client || !s_device_mqtt_connected)
    return;
  gps_solar_update();

  float rv = 0.0f;
  float ri = 0.0f;
  float rkw = 0.0f;
  float rpf = 0.0f;
  float freq = 0.0f;
  float kwh = 0.0f;
  float kvah = 0.0f;
  float rkva = 0.0f;

  if (!s_is_battery_mode) {
    float rv_raw = mb_read_reg1(REG_VOLTAGE, 0.1f);
    float ri_raw = mb_read_reg1(REG_CURRENT, 0.01f);
    float rkw_raw = mb_read_reg1(REG_KW, 0.001f);
    float rpf_raw = mb_read_reg1(REG_PF, 0.01f);
    float freq_raw = mb_read_reg1(REG_FREQ, 0.1f);
    float kwh_raw = mb_read_reg2(REG_KWH, 0.1f);
    float kvah_raw = mb_read_reg2(REG_KVAH, 0.1f);
    float rkva_raw = mb_read_reg1(REG_KVA, 0.001f);

    rv = rv_raw >= 0.0f ? rv_raw : 0.0f;
    ri = ri_raw >= 0.0f ? ri_raw : 0.0f;
    rkw = rkw_raw >= 0.0f ? rkw_raw : 0.0f;
    rpf = (rpf_raw >= 0.0f && rpf_raw <= 1.0f) ? rpf_raw : 0.0f;
    freq = freq_raw >= 0.0f ? freq_raw : 0.0f;
    kwh = kwh_raw >= 0.0f ? kwh_raw : 0.0f;
    kvah = kvah_raw >= 0.0f ? kvah_raw : 0.0f;
    rkva = rkva_raw >= 0.0f ? rkva_raw : 0.0f;

    if (rv_raw >= 0.0f)
      s_cached_rv = rv_raw;
    if (ri_raw >= 0.0f)
      s_cached_ri = ri_raw;
    if (kwh_raw >= 0.0f)
      s_cached_kwh = kwh_raw;
    if (kvah_raw >= 0.0f)
      s_cached_kvah = kvah_raw;

    update_latch_load(ri_raw);
    update_switch_faults(ri_raw);
    update_fault_measurements(rv_raw, ri_raw);
  } else {
    kwh = s_cached_kwh;
    kvah = s_cached_kvah;
  }

  const float yv = 0.0f, yi = 0.0f, yfreq = 0.0f, ypf = 0.0f, ykw = 0.0f,
              ykva = 0.0f;
  const float bv = 0.0f, bi = 0.0f, bfreq = 0.0f, bpf = 0.0f, bkw = 0.0f,
              bkva = 0.0f;

  float tkw = rkw;
  float tkva = rkva;
  float apf = rpf;

  int no_lights_on = 0;
  float active_power_watts = rkw * 1000.0f;
  if (s_relay_on && (ri > 0.02f || active_power_watts > 1.0f)) {
    if (s_nwsl == 0) {
      no_lights_on = (int)roundf(active_power_watts / STREET_LIGHT_WATTAGE);
    } else {
      if (s_is_calibrated && s_calib_a > 0.001f) {
        no_lights_on = (int)roundf(ri / s_calib_a);
      } else {
        no_lights_on = (int)roundf(active_power_watts / STREET_LIGHT_WATTAGE);
        if (no_lights_on > s_nwsl)
          no_lights_on = s_nwsl;
      }
    }
    if (s_nsl > 0 && no_lights_on > s_nsl)
      no_lights_on = s_nsl;
    if (no_lights_on < 0)
      no_lights_on = 0;
  }

  char nsl_buf[16], nwsl_buf[16];
  snprintf(nsl_buf, sizeof(nsl_buf), "%d", s_nsl);
  snprintf(nwsl_buf, sizeof(nwsl_buf), "%d", s_nwsl);

  char topic[64], ts[32] = {0}, sr[8] = {0}, ss_s[8] = {0};
  snprintf(topic, sizeof(topic), "dt/%s", s_imei);
  iso_time_utc(ts, sizeof(ts));
  format_hhmm(s_sunrise_min, sr, sizeof(sr));
  format_hhmm(s_sunset_min, ss_s, sizeof(ss_s));

  cJSON *root = cJSON_CreateObject();
  cJSON_AddStringToObject(root, "device_id", s_imei);
  cJSON_AddStringToObject(root, "time", ts);
  cJSON_AddBoolToObject(root, "on_off", s_relay_on);
  cJSON_AddNumberToObject(root, "fault_code", build_fault_code());
  cjson_add_float_0_15f(root, "latt", s_gps.loc_valid ? s_gps.lat : 0.0);
  cjson_add_float_0_15f(root, "long", s_gps.loc_valid ? s_gps.lon : 0.0);
  cJSON_AddStringToObject(root, "box_no", "");
  cJSON_AddStringToObject(root, "nsl", nsl_buf);
  cJSON_AddStringToObject(root, "nwsl", nwsl_buf);
  cJSON_AddStringToObject(root, "mode", s_mode_server ? "Server(S)" : "Auto(A)");
  cJSON_AddStringToObject(root, "sun_set_time", ss_s);
  cJSON_AddStringToObject(root, "sun_rise_time", sr);
  if (!s_is_battery_mode) {
    cJSON_AddNumberToObject(root, "no_lights_on", no_lights_on);
    cJSON_AddNumberToObject(root, "no_light_on", no_lights_on);

    cjson_add_float_0_2f(root, "voltage_v", rv);
    cjson_add_float_0_2f(root, "current_a", ri);
    cjson_add_float_0_2f(root, "frequency", freq);
    cjson_add_float_0_2f(root, "pf", apf);
    cjson_add_float_0_3f(root, "kw", tkw);
    cjson_add_float_0_2f(root, "kwh", kwh);
    cjson_add_float_0_3f(root, "kva", tkva);
    cjson_add_float_0_2f(root, "kvah", kvah);

    cjson_add_float_0_2f(root, "r_voltage", rv);
    cjson_add_float_0_2f(root, "r_current", ri);
    cjson_add_float_0_2f(root, "r_frequency", freq);
    cjson_add_float_0_2f(root, "r_pf", rpf);
    cjson_add_float_0_3f(root, "r_kw", rkw);
    cjson_add_float_0_2f(root, "r_kwh", kwh);
    cjson_add_float_0_3f(root, "r_kva", rkva);
    cjson_add_float_0_2f(root, "r_kvah", kvah);

    cjson_add_float_0_2f(root, "y_voltage", yv);
    cjson_add_float_0_2f(root, "y_current", yi);
    cjson_add_float_0_2f(root, "y_frequency", yfreq);
    cjson_add_float_0_2f(root, "y_pf", ypf);
    cjson_add_float_0_3f(root, "y_kw", ykw);
    cjson_add_float_0_2f(root, "y_kwh", 0.0f);
    cjson_add_float_0_3f(root, "y_kva", ykva);
    cjson_add_float_0_2f(root, "y_kvah", 0.0f);

    cjson_add_float_0_2f(root, "b_voltage", bv);
    cjson_add_float_0_2f(root, "b_current", bi);
    cjson_add_float_0_2f(root, "b_frequency", bfreq);
    cjson_add_float_0_2f(root, "b_pf", bpf);
    cjson_add_float_0_3f(root, "b_kw", bkw);
    cjson_add_float_0_2f(root, "b_kwh", 0.0f);
    cjson_add_float_0_3f(root, "b_kva", bkva);
    cjson_add_float_0_2f(root, "b_kvah", 0.0f);
  }

  cJSON_AddBoolToObject(root, "modbus_online", s_modbus_online);
  cJSON_AddBoolToObject(root, "gps_locked_once", s_gps_locked_once);
  cJSON_AddStringToObject(root, "power_source",
                          s_is_battery_mode ? "BATTERY" : "AC_ADAPTER");

  char *payload = cJSON_PrintUnformatted(root);
  if (payload) {
    int mid =
        esp_mqtt_client_publish(s_device_mqtt_client, topic, payload, 0, 1, 0);
    ESP_LOGI(TAG,
             "Telemetry published mid=%d | V=%.1f I=%.2f kW=%.3f"
             " kWh=%.1f kVA=%.3f PF=%.2f freq=%.1f mode=%s sr=%s ss=%s "
             "fault=%d modbus=%s",
             mid, rv, ri, rkw, kwh, rkva, rpf, freq,
             s_mode_server ? "Server(S)" : "Auto(A)", sr, ss_s,
             build_fault_code(), s_modbus_online ? "OK" : "NO");
    free(payload);
    s_startup_telemetry_sent = true;
  }
  cJSON_Delete(root);
}

/* ========================================================================== */
/* Device MQTT subscriptions                                                  */
/* ========================================================================== */
static int s_last_sub_msg_id = -1;

static void subscribe_device_topics(esp_mqtt_client_handle_t client) {
  char t[160];
  snprintf(t, sizeof(t), "cmd/%s/#", s_imei);
  esp_mqtt_client_subscribe(client, t, 1);

  snprintf(t, sizeof(t), "$aws/things/%s/jobs/notify", s_imei);
  esp_mqtt_client_subscribe(client, t, 1);
  snprintf(t, sizeof(t), "$aws/things/%s/jobs/get/accepted", s_imei);
  esp_mqtt_client_subscribe(client, t, 1);
  snprintf(t, sizeof(t), "$aws/things/%s/jobs/get/rejected", s_imei);
  esp_mqtt_client_subscribe(client, t, 1);
  snprintf(t, sizeof(t), "$aws/things/%s/jobs/+/get/accepted", s_imei);
  esp_mqtt_client_subscribe(client, t, 1);
  snprintf(t, sizeof(t), "$aws/things/%s/jobs/+/get/rejected", s_imei);
  esp_mqtt_client_subscribe(client, t, 1);
  snprintf(t, sizeof(t), "$aws/things/%s/jobs/+/update/accepted", s_imei);
  esp_mqtt_client_subscribe(client, t, 1);
  snprintf(t, sizeof(t), "$aws/things/%s/jobs/+/update/rejected", s_imei);
  s_last_sub_msg_id = esp_mqtt_client_subscribe(client, t, 1);
}

static bool is_auto_mode_str(const char *s) {
  if (!s)
    return false;
  return (strcasecmp(s, "auto") == 0 || strcasecmp(s, "Auto(A)") == 0 ||
          strcasecmp(s, "A") == 0);
}

static void mqtt_device_handler(void *arg, esp_event_base_t base, int32_t eid,
                                void *edata) {
  (void)arg;
  (void)base;
  esp_mqtt_event_handle_t ev = edata;

  switch ((esp_mqtt_event_id_t)eid) {
  case MQTT_EVENT_CONNECTED:
    s_device_mqtt_connected = true;
    ESP_LOGI(TAG, "Device MQTT connected");
    subscribe_device_topics(ev->client);
    s_force_fault_sync = true;
    s_startup_telemetry_sent = false;
    s_next_telemetry_epoch = 0;
    break;

  case MQTT_EVENT_DISCONNECTED:
    s_device_mqtt_connected = false;
    ESP_LOGW(TAG, "Device MQTT disconnected");
    break;

  case MQTT_EVENT_SUBSCRIBED:
    ESP_LOGI(TAG, "MQTT subscribed msg_id=%d", ev->msg_id);
    if (ev->msg_id == s_last_sub_msg_id) {
      char t[160];
      snprintf(t, sizeof(t), "$aws/things/%s/jobs/get", s_imei);
      char pay[64];
      snprintf(pay, sizeof(pay), "{\"clientToken\":\"%s\"}", s_imei);
      esp_mqtt_client_publish(ev->client, t, pay, 0, 1, 0);
      ESP_LOGI(TAG, "OTA: Subscriptions active. Querying pending jobs...");
    }
    break;

  case MQTT_EVENT_ERROR:
    ESP_LOGE(TAG, "MQTT event error: type=%d", ev->error_handle->error_type);
    break;

  case MQTT_EVENT_DATA: {
    if (!ev->topic || ev->topic_len <= 0)
      break;
    char topic[160] = {0};
    int tl = ev->topic_len < (int)sizeof(topic) - 1 ? ev->topic_len
                                                    : (int)sizeof(topic) - 1;
    memcpy(topic, ev->topic, tl);
    ESP_LOGI(TAG, "MQTT DATA received: topic=%s", topic);

    char report_t[96];
    snprintf(report_t, sizeof(report_t), "cmd/%s/report", s_imei);
    char control_t[96];
    snprintf(control_t, sizeof(control_t), "cmd/%s/control", s_imei);
    char set_nsl_t[96];
    snprintf(set_nsl_t, sizeof(set_nsl_t), "cmd/%s/set_nsl", s_imei);
    char set_nwsl_t[96];
    snprintf(set_nwsl_t, sizeof(set_nwsl_t), "cmd/%s/set_nwsl", s_imei);
    char set_schedule_t[96];
    snprintf(set_schedule_t, sizeof(set_schedule_t), "cmd/%s/set_schedule",
             s_imei);
    char set_location_t[96];
    snprintf(set_location_t, sizeof(set_location_t), "cmd/%s/set_location",
             s_imei);

    if (!strcmp(topic, report_t)) {
      cJSON *r = cJSON_ParseWithLength(ev->data, ev->data_len);
      if (r) {
        cJSON *a = cJSON_GetObjectItem(r, "action");
        if (cJSON_IsString(a) && !strcmp(a->valuestring, "report"))
          s_force_telemetry = true;
        cJSON_Delete(r);
      }
    } else if (!strcmp(topic, set_nsl_t)) {
      cJSON *r = cJSON_ParseWithLength(ev->data, ev->data_len);
      if (r) {
        cJSON *nsl_item = cJSON_GetObjectItem(r, "nsl");
        if (!nsl_item)
          nsl_item = cJSON_GetObjectItem(r, "NSL");
        if (nsl_item) {
          int val = cJSON_IsNumber(nsl_item)
                        ? nsl_item->valueint
                        : (cJSON_IsString(nsl_item) ? atoi(nsl_item->valuestring)
                                                    : -1);
          if (val >= 0) {
            s_nsl = val;
            save_light_logic_to_nvs();
            ESP_LOGI(TAG, "MQTT updated NSL: %d", s_nsl);
            s_force_telemetry = true;
          }
        }
        cJSON_Delete(r);
      }
    } else if (!strcmp(topic, set_nwsl_t)) {
      cJSON *r = cJSON_ParseWithLength(ev->data, ev->data_len);
      if (r) {
        cJSON *nwsl_item = cJSON_GetObjectItem(r, "nwsl");
        if (!nwsl_item)
          nwsl_item = cJSON_GetObjectItem(r, "NWSL");
        if (nwsl_item) {
          int val =
              cJSON_IsNumber(nwsl_item)
                  ? nwsl_item->valueint
                  : (cJSON_IsString(nwsl_item) ? atoi(nwsl_item->valuestring)
                                               : -1);
          if (val >= 0) {
            s_nwsl = val;
            s_is_calibrated = false;
            s_calib_a = 0.0f;
            save_light_logic_to_nvs();
            ESP_LOGI(TAG, "MQTT updated NWSL: %d (calibration reset)", s_nwsl);
            s_force_telemetry = true;
          }
        }
        cJSON_Delete(r);
      }
    } else if (!strcmp(topic, set_schedule_t)) {
      cJSON *r = cJSON_ParseWithLength(ev->data, ev->data_len);
      if (r) {
        cJSON *mode_item = cJSON_GetObjectItem(r, "mode");
        if (cJSON_IsString(mode_item) &&
            is_auto_mode_str(mode_item->valuestring)) {
          revert_to_auto_schedule("MQTT mode=auto");
          cJSON_Delete(r);
          break;
        }

        cJSON *sr_item = cJSON_GetObjectItem(r, "sun_rise_time");
        cJSON *ss_item = cJSON_GetObjectItem(r, "sun_set_time");
        int new_sr = s_sunrise_min;
        int new_ss = s_sunset_min;
        bool changed = false;

        if (cJSON_IsString(sr_item)) {
          int hh = 0, mm = 0;
          if (sscanf(sr_item->valuestring, "%d:%d", &hh, &mm) == 2 && hh >= 0 &&
              hh < 24 && mm >= 0 && mm < 60) {
            new_sr = hh * 60 + mm;
            changed = true;
          }
        }
        if (cJSON_IsString(ss_item)) {
          int hh = 0, mm = 0;
          if (sscanf(ss_item->valuestring, "%d:%d", &hh, &mm) == 2 && hh >= 0 &&
              hh < 24 && mm >= 0 && mm < 60) {
            new_ss = hh * 60 + mm;
            changed = true;
          }
        }

        if (changed) {
          if (s_gps.loc_valid) {
            int gsr = calc_sun_minutes(true);
            int gss = calc_sun_minutes(false);
            if (gsr >= 0 && gss >= 0) {
              s_gps_sunrise_min = gsr;
              s_gps_sunset_min = gss;
            }
          }

          bool matches_gps = false;
          if (s_gps_sunrise_min >= 0 && s_gps_sunset_min >= 0 && new_sr >= 0 &&
              new_ss >= 0) {
            int sr_diff = abs(new_sr - s_gps_sunrise_min);
            int ss_diff = abs(new_ss - s_gps_sunset_min);
            matches_gps = (sr_diff <= 1 && ss_diff <= 1);
          }

          if (matches_gps) {
            revert_to_auto_schedule("MQTT set_schedule matches GPS");
          } else {
            s_sunrise_min = new_sr;
            s_sunset_min = new_ss;
            s_custom_schedule_active = true;
            s_mode_server = true;

            time_t now_epoch = time(NULL);
            bool is_time_valid = s_gps.time_valid || (now_epoch > 1700000000LL);
            if (is_time_valid) {
              time_t local_t = now_epoch + IST_GMT_OFFSET_SEC;
              time_t op_t = local_t - (8 * 3600);
              struct tm op_tm = {0};
              gmtime_r(&op_t, &op_tm);
              s_custom_set_day = op_tm.tm_mday;
              s_custom_set_mon = op_tm.tm_mon;
              s_custom_set_year = op_tm.tm_year;
            } else {
              s_custom_set_day = -1;
              s_custom_set_mon = -1;
              s_custom_set_year = -1;
            }

            s_solar_valid = (s_sunrise_min >= 0 && s_sunset_min >= 0);
            solar_save_to_nvs();
            s_pending_sun_check = true;
            s_force_telemetry = true;
            ESP_LOGI(TAG,
                     "MQTT updated custom schedule: sunrise=%02d:%02d, "
                     "sunset=%02d:%02d (mode=SERVER)",
                     s_sunrise_min >= 0 ? s_sunrise_min / 60 : -1,
                     s_sunrise_min >= 0 ? s_sunrise_min % 60 : -1,
                     s_sunset_min >= 0 ? s_sunset_min / 60 : -1,
                     s_sunset_min >= 0 ? s_sunset_min % 60 : -1);
          }
        }
        cJSON_Delete(r);
      }
    } else if (!strcmp(topic, set_location_t)) {
      cJSON *r = cJSON_ParseWithLength(ev->data, ev->data_len);
      if (r) {
        cJSON *lat_item = cJSON_GetObjectItem(r, "latitude");
        cJSON *lng_item = cJSON_GetObjectItem(r, "longitude");
        if (cJSON_IsNumber(lat_item) && cJSON_IsNumber(lng_item)) {
          double lat = lat_item->valuedouble;
          double lng = lng_item->valuedouble;

          if ((int)lat == 78 && (int)lng == 98) {
            s_location_from_server = false;
            s_gps.loc_valid = false;
            s_gps_locked_once = false;
            s_pending_gps_reacquire = true;
            solar_save_to_nvs();
            ESP_LOGI(TAG,
                     "MQTT set_location: sentinel (78,98) — reverted to "
                     "hardware GPS location");
            s_force_telemetry = true;
          } else if (lat >= -90.0 && lat <= 90.0 && lng >= -180.0 &&
                     lng <= 180.0) {
            s_gps.lat = lat;
            s_gps.lon = lng;
            s_gps.loc_valid = true;
            s_gps_locked_once = true;
            s_location_from_server = true;

            int sr = calc_sun_minutes(true);
            int ss = calc_sun_minutes(false);
            if (sr >= 0 && ss >= 0) {
              s_gps_sunrise_min = sr;
              s_gps_sunset_min = ss;
              if (!s_custom_schedule_active) {
                s_sunrise_min = sr;
                s_sunset_min = ss;
                s_solar_valid = true;
              }
            }

            solar_save_to_nvs();
            s_pending_sun_check = true;
            s_force_telemetry = true;
            ESP_LOGI(TAG,
                     "MQTT set_location: lat=%.6f lon=%.6f -> "
                     "sunrise=%02d:%02d sunset=%02d:%02d",
                     lat, lng, s_sunrise_min >= 0 ? s_sunrise_min / 60 : -1,
                     s_sunrise_min >= 0 ? s_sunrise_min % 60 : -1,
                     s_sunset_min >= 0 ? s_sunset_min / 60 : -1,
                     s_sunset_min >= 0 ? s_sunset_min % 60 : -1);
          } else {
            ESP_LOGW(TAG, "MQTT set_location: out-of-range lat=%.6f lon=%.6f",
                     lat, lng);
          }
        } else {
          ESP_LOGW(TAG,
                   "MQTT set_location: missing or invalid latitude/longitude");
        }
        cJSON_Delete(r);
      }
    } else if (!strcmp(topic, control_t)) {
      cJSON *r = cJSON_ParseWithLength(ev->data, ev->data_len);
      if (r) {
        cJSON *mode_item = cJSON_GetObjectItem(r, "mode");
        if (cJSON_IsString(mode_item) &&
            is_auto_mode_str(mode_item->valuestring)) {
          revert_to_auto_schedule("MQTT control mode=auto");
        }

        cJSON *rel = cJSON_GetObjectItem(r, "relay");
        cJSON *oo = cJSON_GetObjectItem(r, "on_off");
        if (cJSON_IsString(rel)) {
          if (!strcmp(rel->valuestring, "ON")) {
            relay_set_manual_override();
            s_pending_relay_cmd = 1;
          } else if (!strcmp(rel->valuestring, "OFF")) {
            relay_set_manual_override();
            s_pending_relay_cmd = 2;
          }
        } else if (cJSON_IsBool(oo)) {
          relay_set_manual_override();
          s_pending_relay_cmd = cJSON_IsTrue(oo) ? 1 : 2;
        }

        bool updated = false;
        cJSON *nsl_item = cJSON_GetObjectItem(r, "nsl");
        if (!nsl_item)
          nsl_item = cJSON_GetObjectItem(r, "NSL");
        if (nsl_item) {
          int val = cJSON_IsNumber(nsl_item)
                        ? nsl_item->valueint
                        : (cJSON_IsString(nsl_item) ? atoi(nsl_item->valuestring)
                                                    : -1);
          if (val >= 0) {
            s_nsl = val;
            updated = true;
          }
        }
        cJSON *nwsl_item = cJSON_GetObjectItem(r, "nwsl");
        if (!nwsl_item)
          nwsl_item = cJSON_GetObjectItem(r, "NWSL");
        if (nwsl_item) {
          int val =
              cJSON_IsNumber(nwsl_item)
                  ? nwsl_item->valueint
                  : (cJSON_IsString(nwsl_item) ? atoi(nwsl_item->valuestring)
                                               : -1);
          if (val >= 0) {
            s_nwsl = val;
            updated = true;
            s_is_calibrated = false;
            s_calib_a = 0.0f;
          }
        }
        if (updated) {
          save_light_logic_to_nvs();
          ESP_LOGI(TAG,
                   "MQTT updated light logic: NSL=%d, NWSL=%d (calibrated=%d)",
                   s_nsl, s_nwsl, s_is_calibrated);
        }

        s_force_telemetry = true;
        cJSON_Delete(r);
      }
    }

    char jobs_get_list_t[128];
    snprintf(jobs_get_list_t, sizeof(jobs_get_list_t),
             "$aws/things/%s/jobs/get/accepted", s_imei);
    if (!strcmp(topic, jobs_get_list_t)) {
      cJSON *r = cJSON_ParseWithLength(ev->data, ev->data_len);
      if (r) {
        char *printed_json = cJSON_Print(r);
        if (printed_json) {
          ESP_LOGI(TAG, "OTA: Received general jobs list:\n%s", printed_json);
          free(printed_json);
        }
        cJSON *queued = cJSON_GetObjectItem(r, "queuedJobs");
        if (cJSON_IsArray(queued)) {
          cJSON *entry;
          cJSON_ArrayForEach(entry, queued) {
            cJSON *jid = cJSON_GetObjectItem(entry, "jobId");
            if (cJSON_IsString(jid)) {
              char get_t[160];
              snprintf(get_t, sizeof(get_t), "$aws/things/%s/jobs/%s/get",
                       s_imei, jid->valuestring);
              int res = esp_mqtt_client_publish(
                  ev->client, get_t, "{\"clientToken\":\"\"}", 0, 1, 0);
              ESP_LOGI(TAG,
                       "OTA: (Startup) requested job doc for %s (result=%d)",
                       jid->valuestring, res);
            }
          }
        }
        cJSON *in_progress = cJSON_GetObjectItem(r, "inProgressJobs");
        if (cJSON_IsArray(in_progress)) {
          cJSON *entry;
          cJSON_ArrayForEach(entry, in_progress) {
            cJSON *jid = cJSON_GetObjectItem(entry, "jobId");
            if (cJSON_IsString(jid)) {
              char get_t[160];
              snprintf(get_t, sizeof(get_t), "$aws/things/%s/jobs/%s/get",
                       s_imei, jid->valuestring);
              int res = esp_mqtt_client_publish(
                  ev->client, get_t, "{\"clientToken\":\"\"}", 0, 1, 0);
              ESP_LOGI(TAG,
                       "OTA: (Startup) requested in-progress job doc for %s "
                       "(result=%d)",
                       jid->valuestring, res);
            }
          }
        }
        cJSON_Delete(r);
      }
      break;
    }

    char jobs_notify_t[100];
    snprintf(jobs_notify_t, sizeof(jobs_notify_t), "$aws/things/%s/jobs/notify",
             s_imei);
    if (!strcmp(topic, jobs_notify_t)) {
      cJSON *r = cJSON_ParseWithLength(ev->data, ev->data_len);
      if (r) {
        cJSON *jobs = cJSON_GetObjectItem(r, "jobs");
        cJSON *queued = jobs ? cJSON_GetObjectItem(jobs, "QUEUED") : NULL;
        if (cJSON_IsArray(queued)) {
          cJSON *entry;
          cJSON_ArrayForEach(entry, queued) {
            cJSON *jid = cJSON_GetObjectItem(entry, "jobId");
            if (cJSON_IsString(jid)) {
              char get_t[160];
              snprintf(get_t, sizeof(get_t), "$aws/things/%s/jobs/%s/get",
                       s_imei, jid->valuestring);
              int res = esp_mqtt_client_publish(
                  ev->client, get_t, "{\"clientToken\":\"\"}", 0, 1, 0);
              ESP_LOGI(TAG, "OTA: requested job doc for %s (result=%d)",
                       jid->valuestring, res);
            }
          }
        }
        cJSON_Delete(r);
      }
      break;
    }

    char jobs_get_pfx[100];
    snprintf(jobs_get_pfx, sizeof(jobs_get_pfx), "$aws/things/%s/jobs/",
             s_imei);
    if (!strncmp(topic, jobs_get_pfx, strlen(jobs_get_pfx)) &&
        strstr(topic, "/get/accepted") && strcmp(topic, jobs_get_list_t) != 0) {
      cJSON *r = cJSON_ParseWithLength(ev->data, ev->data_len);
      if (!r) {
        ESP_LOGE(TAG, "OTA: cJSON parsing failed! len=%d topic=%s data=%.*s",
                 ev->data_len, topic, ev->data_len > 200 ? 200 : ev->data_len,
                 ev->data);
      }
      if (r) {
        char *printed_json = cJSON_Print(r);
        if (printed_json) {
          ESP_LOGI(TAG, "OTA: Received job document:\n%s", printed_json);
          free(printed_json);
        }
        cJSON *exec = cJSON_GetObjectItem(r, "execution");
        cJSON *jid = exec ? cJSON_GetObjectItem(exec, "jobId") : NULL;
        cJSON *doc = exec ? cJSON_GetObjectItem(exec, "jobDocument") : NULL;
        cJSON *op = doc ? cJSON_GetObjectItem(doc, "operation") : NULL;
        cJSON *url = doc ? cJSON_GetObjectItem(doc, "firmwareUrl") : NULL;
        cJSON *ver = doc ? cJSON_GetObjectItem(doc, "firmwareVersion") : NULL;

        if (cJSON_IsString(op) && !strcmp(op->valuestring, "firmware_update") &&
            cJSON_IsString(jid) && cJSON_IsString(url)) {
#ifndef CONFIG_FIRMWARE_VERSION
#define CONFIG_FIRMWARE_VERSION "1.0.0"
#endif
          if (cJSON_IsString(ver) &&
              !strcmp(ver->valuestring, CONFIG_FIRMWARE_VERSION)) {
            ESP_LOGW(TAG, "OTA: already on v%s — skipping job %s",
                     CONFIG_FIRMWARE_VERSION, jid->valuestring);
            ota_report_status(jid->valuestring, "SUCCEEDED", NULL, NULL, NULL);
          } else if (!s_ota_pending) {
            strlcpy(s_ota_job_id, jid->valuestring, sizeof(s_ota_job_id));
            strlcpy(s_ota_url, url->valuestring, sizeof(s_ota_url));
            s_ota_pending = true;
            ESP_LOGI(TAG, "OTA: queued job %s ver=%s", s_ota_job_id,
                     cJSON_IsString(ver) ? ver->valuestring : "?");
          }
        }
        cJSON_Delete(r);
      }
      break;
    }

    char jobs_rej_pfx[100];
    snprintf(jobs_rej_pfx, sizeof(jobs_rej_pfx), "$aws/things/%s/jobs/",
             s_imei);
    if (!strncmp(topic, jobs_rej_pfx, strlen(jobs_rej_pfx)) &&
        strstr(topic, "/get/rejected")) {
      ESP_LOGE(TAG, "OTA: Job fetch request REJECTED on topic %s", topic);
      cJSON *r = cJSON_ParseWithLength(ev->data, ev->data_len);
      if (r) {
        char *printed_json = cJSON_Print(r);
        if (printed_json) {
          ESP_LOGE(TAG, "OTA: Rejection details:\n%s", printed_json);
          free(printed_json);
        }
        cJSON_Delete(r);
      }
      break;
    }
    break;
  }
  default:
    break;
  }
}

/* ========================================================================== */
/* MQTT chunk accumulator (provisioning)                                      */
/* ========================================================================== */
static void acc_reset(void) { memset(&s_acc, 0, sizeof(s_acc)); }

static bool acc_accept_chunk(const esp_mqtt_event_handle_t ev, char *tout,
                             size_t tsz, char *jout, size_t jsz) {
  if (!ev || !tout || !jout)
    return false;
  char topic[MAX_TOPIC_LEN] = {0};
  int tlen = ev->topic_len;

  if (ev->current_data_offset == 0) {
    if (tlen <= 0 || tlen >= MAX_TOPIC_LEN || !ev->topic) {
      xEventGroupSetBits(s_provision_events, BIT_ERROR);
      return false;
    }
    memcpy(topic, ev->topic, tlen);
    topic[tlen] = '\0';
  } else {
    if (!s_acc.topic[0]) {
      xEventGroupSetBits(s_provision_events, BIT_ERROR);
      return false;
    }
    safe_copy(topic, sizeof(topic), s_acc.topic);
  }

  if (ev->total_data_len <= 0 || ev->total_data_len >= MAX_MQTT_JSON_LEN) {
    xEventGroupSetBits(s_provision_events, BIT_ERROR);
    return false;
  }
  if (ev->current_data_offset == 0) {
    acc_reset();
    safe_copy(s_acc.topic, sizeof(s_acc.topic), topic);
    s_acc.total_len = ev->total_data_len;
    s_acc.active = true;
  }
  if (!s_acc.active || strcmp(s_acc.topic, topic) != 0) {
    xEventGroupSetBits(s_provision_events, BIT_ERROR);
    return false;
  }
  if (ev->current_data_offset != s_acc.collected) {
    xEventGroupSetBits(s_provision_events, BIT_ERROR);
    return false;
  }
  int cl = ev->data_len;
  if ((s_acc.collected + cl) >= (int)sizeof(s_acc.data)) {
    xEventGroupSetBits(s_provision_events, BIT_ERROR);
    return false;
  }
  memcpy(&s_acc.data[s_acc.collected], ev->data, cl);
  s_acc.collected += cl;
  s_acc.data[s_acc.collected] = '\0';
  if (s_acc.collected < s_acc.total_len)
    return false;
  safe_copy(tout, tsz, s_acc.topic);
  safe_copy(jout, jsz, s_acc.data);
  acc_reset();
  return true;
}

/* ========================================================================== */
/* Provisioning MQTT event handler                                            */
/* ========================================================================== */
static void handle_create_cert_accepted(esp_mqtt_client_handle_t client,
                                        cJSON *root) {
  cJSON *cert = cJSON_GetObjectItem(root, "certificatePem");
  cJSON *key = cJSON_GetObjectItem(root, "privateKey");
  cJSON *token = cJSON_GetObjectItem(root, "certificateOwnershipToken");
  if (!cJSON_IsString(cert) || !cJSON_IsString(key) || !cJSON_IsString(token)) {
    xEventGroupSetBits(s_provision_events, BIT_ERROR);
    return;
  }
  safe_copy(s_device_cert_pem, sizeof(s_device_cert_pem), cert->valuestring);
  safe_copy(s_device_key_pem, sizeof(s_device_key_pem), key->valuestring);
  safe_copy(s_ownership_token, sizeof(s_ownership_token), token->valuestring);
  if (!pem_cert_is_valid(s_device_cert_pem) ||
      !pem_key_is_valid(s_device_key_pem)) {
    xEventGroupSetBits(s_provision_events, BIT_ERROR);
    return;
  }
  ESP_LOGI(TAG, "Cert received (%u/%u bytes)",
           (unsigned)strlen(s_device_cert_pem),
           (unsigned)strlen(s_device_key_pem));
  xEventGroupSetBits(s_provision_events, BIT_CERT_RECEIVED);

  cJSON *prov = cJSON_CreateObject();
  cJSON *params = cJSON_CreateObject();
  cJSON_AddStringToObject(prov, "certificateOwnershipToken", s_ownership_token);
  cJSON_AddStringToObject(params, "SerialNumber", s_imei);
  cJSON_AddItemToObject(prov, "parameters", params);
  char *payload = cJSON_PrintUnformatted(prov);
  if (payload) {
    esp_mqtt_client_publish(client, TOPIC_PROVISION, payload, 0, 1, 0);
    free(payload);
  }
  cJSON_Delete(prov);
}

static void handle_provision_accepted(cJSON *root) {
  cJSON *thing = cJSON_GetObjectItem(root, "thingName");
  safe_copy(s_thing_name, sizeof(s_thing_name),
            (cJSON_IsString(thing) && thing->valuestring[0])
                ? thing->valuestring
                : s_imei);
  ESP_LOGI(TAG, "Thing registered: %s", s_thing_name);
  xEventGroupSetBits(s_provision_events, BIT_PROV_ACCEPTED);
}

static void mqtt_provision_handler(void *arg, esp_event_base_t base,
                                   int32_t eid, void *edata) {
  (void)arg;
  (void)base;
  esp_mqtt_event_handle_t ev = edata;
  esp_mqtt_client_handle_t client = ev->client;

  switch ((esp_mqtt_event_id_t)eid) {
  case MQTT_EVENT_CONNECTED:
    esp_mqtt_client_subscribe(client, TOPIC_CREATE_CERT_ACC, 1);
    esp_mqtt_client_subscribe(client, TOPIC_CREATE_CERT_REJ, 1);
    esp_mqtt_client_subscribe(client, TOPIC_PROVISION_ACC, 1);
    esp_mqtt_client_subscribe(client, TOPIC_PROVISION_REJ, 1);
    xEventGroupSetBits(s_provision_events, BIT_CONNECTED);
    break;
  case MQTT_EVENT_SUBSCRIBED: {
    static int sc = 0;
    sc++;
    if (sc >= 4) {
      sc = 0;
      esp_mqtt_client_publish(client, TOPIC_CREATE_CERT, "{}", 0, 1, 0);
      xEventGroupSetBits(s_provision_events, BIT_SUBSCRIBED);
    }
    break;
  }
  case MQTT_EVENT_DATA: {
    static char topic[MAX_TOPIC_LEN];
    static char json[MAX_MQTT_JSON_LEN];
    if (!acc_accept_chunk(ev, topic, sizeof(topic), json, sizeof(json)))
      break;
    cJSON *root = cJSON_Parse(json);
    if (!root) {
      xEventGroupSetBits(s_provision_events, BIT_ERROR);
      break;
    }
    if (!strcmp(topic, TOPIC_CREATE_CERT_ACC))
      handle_create_cert_accepted(client, root);
    else if (!strcmp(topic, TOPIC_CREATE_CERT_REJ))
      xEventGroupSetBits(s_provision_events, BIT_ERROR);
    else if (!strcmp(topic, TOPIC_PROVISION_ACC))
      handle_provision_accepted(root);
    else if (!strcmp(topic, TOPIC_PROVISION_REJ))
      xEventGroupSetBits(s_provision_events, BIT_ERROR);
    cJSON_Delete(root);
    break;
  }
  case MQTT_EVENT_ERROR:
    xEventGroupSetBits(s_provision_events, BIT_ERROR);
    break;
  default:
    break;
  }
}

/* ========================================================================== */
/* Fleet provisioning                                                         */
/* ========================================================================== */
static esp_err_t ccms_fleet_provision(void) {
  if (nvs_is_provisioned()) {
    ESP_LOGI(TAG, "Already provisioned");
    return ESP_OK;
  }
  read_device_imei(s_imei, sizeof(s_imei));
  s_provision_events = xEventGroupCreate();
  if (!s_provision_events)
    return ESP_ERR_NO_MEM;

  char cid[32];
  snprintf(cid, sizeof(cid), "factory-%s", s_imei);
  esp_mqtt_client_config_t cfg = {
      .broker = {.address = {.uri = MQTT_BROKER_URI, .port = MQTT_BROKER_PORT},
                 .verification = {.crt_bundle_attach = esp_crt_bundle_attach}},
      .credentials =
          {.client_id = cid,
           .authentication = {.certificate = (const char *)claim_cert_pem_start,
                              .key = (const char *)claim_key_pem_start}},
      .session = {.keepalive = MQTT_KEEPALIVE_PROV},
  };
  esp_mqtt_client_handle_t client = esp_mqtt_client_init(&cfg);
  if (!client) {
    vEventGroupDelete(s_provision_events);
    return ESP_ERR_NO_MEM;
  }
  esp_mqtt_client_register_event(client, ESP_EVENT_ANY_ID,
                                 mqtt_provision_handler, NULL);

  esp_err_t err = esp_mqtt_client_start(client);
  if (err != ESP_OK) {
    esp_mqtt_client_destroy(client);
    vEventGroupDelete(s_provision_events);
    return err;
  }
  EventBits_t bits =
      xEventGroupWaitBits(s_provision_events, BIT_PROV_ACCEPTED | BIT_ERROR,
                          pdTRUE, pdFALSE, pdMS_TO_TICKS(PROVISION_TIMEOUT_MS));
  esp_mqtt_client_stop(client);
  esp_mqtt_client_destroy(client);
  vEventGroupDelete(s_provision_events);
  s_provision_events = NULL;

  if (bits & BIT_ERROR)
    return ESP_FAIL;
  if (!(bits & BIT_PROV_ACCEPTED))
    return ESP_ERR_TIMEOUT;

  err = nvs_save_device_certs();
  if (err != ESP_OK)
    return err;
  ESP_LOGI(TAG, "Provisioning complete, thing=%s", s_thing_name);
  return ESP_OK;
}

/* ========================================================================== */
/* Device connect                                                             */
/* ========================================================================== */
static esp_mqtt_client_handle_t ccms_connect_device(void) {
  static char cert[4096], key[4096];
  if (s_imei[0] == '\0')
    read_device_imei(s_imei, sizeof(s_imei));
  if (nvs_load_device_certs(cert, sizeof(cert), key, sizeof(key)) != ESP_OK) {
    ESP_LOGE(TAG, "Cert load failed");
    nvs_clear_provisioned_flag();
    return NULL;
  }
  esp_mqtt_client_config_t cfg = {
      .broker = {.address = {.uri = MQTT_BROKER_URI, .port = MQTT_BROKER_PORT},
                 .verification = {.crt_bundle_attach = esp_crt_bundle_attach}},
      .credentials = {.client_id = s_imei,
                      .authentication = {.certificate = cert, .key = key}},
      .session = {.keepalive = MQTT_KEEPALIVE_DEV},
      .buffer = {.size = 4096},
  };
  esp_mqtt_client_handle_t client = esp_mqtt_client_init(&cfg);
  if (!client)
    return NULL;
  esp_mqtt_client_register_event(client, ESP_EVENT_ANY_ID, mqtt_device_handler,
                                 NULL);
  if (esp_mqtt_client_start(client) != ESP_OK) {
    esp_mqtt_client_destroy(client);
    return NULL;
  }
  s_device_mqtt_client = client;
  return client;
}

/* ========================================================================== */
/* Hardware init                                                              */
/* ========================================================================== */
static void ccms_hw_init(void) {
  gpio_config_t io = {
      .pin_bit_mask = (1ULL << RS485_EN_PIN) | (1ULL << RELAY_SET_PIN) |
                      (1ULL << RELAY_RESET_PIN) | (1ULL << POWER_RELAY_PIN),
      .mode = GPIO_MODE_OUTPUT,
      .pull_up_en = GPIO_PULLUP_DISABLE,
      .pull_down_en = GPIO_PULLDOWN_DISABLE,
      .intr_type = GPIO_INTR_DISABLE,
  };
  ESP_ERROR_CHECK(gpio_config(&io));

  gpio_config_t io_in = {
      .pin_bit_mask = (1ULL << DOOR_PIN),
      .mode = GPIO_MODE_INPUT,
      .pull_up_en = GPIO_PULLUP_ENABLE,
      .pull_down_en = GPIO_PULLDOWN_DISABLE,
      .intr_type = GPIO_INTR_DISABLE,
  };
  ESP_ERROR_CHECK(gpio_config(&io_in));

  gpio_set_level(RS485_EN_PIN, 0);
  gpio_set_level(POWER_RELAY_PIN, s_is_battery_mode ? 1 : 0);
  gpio_set_level(RELAY_SET_PIN, 1);
  gpio_set_level(RELAY_RESET_PIN, 1);
  relay_off();
  ESP_LOGI(TAG,
           "Boot: relay latched OFF — waiting for time sync before sun relay "
           "logic");

  uart_config_t mb = {.baud_rate = 9600,
                      .data_bits = UART_DATA_8_BITS,
                      .parity = UART_PARITY_DISABLE,
                      .stop_bits = UART_STOP_BITS_1,
                      .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
                      .source_clk = UART_SCLK_APB};
  ESP_ERROR_CHECK(uart_driver_install(RS485_UART_NUM, 1024, 0, 0, NULL, 0));
  ESP_ERROR_CHECK(uart_param_config(RS485_UART_NUM, &mb));
  ESP_ERROR_CHECK(uart_set_pin(RS485_UART_NUM, RS485_TX_PIN, RS485_RX_PIN,
                               UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));

  uart_config_t gps = {.baud_rate = 9600,
                       .data_bits = UART_DATA_8_BITS,
                       .parity = UART_PARITY_DISABLE,
                       .stop_bits = UART_STOP_BITS_1,
                       .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
                       .source_clk = UART_SCLK_APB};
  ESP_ERROR_CHECK(uart_driver_install(GPS_UART_NUM, 1024, 0, 0, NULL, 0));
  ESP_ERROR_CHECK(uart_param_config(GPS_UART_NUM, &gps));
  ESP_ERROR_CHECK(uart_set_pin(GPS_UART_NUM, GPS_TX_PIN, GPS_RX_PIN,
                               UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));

  solar_load_from_nvs();
  load_light_logic_from_nvs();
  ESP_LOGI(TAG,
           "HW init done — RS485 UART2 TX=%d RX=%d DE=%d slave=0x%02X "
           "FC=0x%02X",
           RS485_TX_PIN, RS485_RX_PIN, RS485_EN_PIN, MB_SLAVE_ID, MB_FC);
}

static void wifi_mqtt_task(void *pvParameters) {
  esp_err_t ret;
  while (1) {
    ret = wifi_init_sta_blocking();
    if (ret == ESP_OK) {
      break;
    }
    if (ret == ESP_ERR_TIMEOUT || ret == ESP_FAIL) {
      ESP_LOGW(TAG,
               "Initial Wi-Fi connection timed out/failed. Continuing "
               "background connection attempts...");
      while (1) {
        if (s_wifi_events) {
          EventBits_t bits = xEventGroupWaitBits(
              s_wifi_events, WIFI_CONNECTED_BIT, pdFALSE, pdFALSE,
              pdMS_TO_TICKS(5000));
          if (bits & WIFI_CONNECTED_BIT) {
            esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
            esp_sntp_setservername(0, "pool.ntp.org");
            esp_sntp_init();
            ESP_LOGI(TAG, "Wi-Fi connected. SNTP initialized.");
            break;
          }
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
      }
      break;
    }
    ESP_LOGE(TAG, "Wi-Fi initialization failed (err=%d). Retrying in 30s...",
             ret);
    vTaskDelay(pdMS_TO_TICKS(30000));
  }

  while (1) {
    if (nvs_is_provisioned()) {
      ESP_LOGI(TAG, "Device is already provisioned.");
      break;
    }
    ESP_LOGI(TAG, "Starting fleet provisioning...");
    ret = ccms_fleet_provision();
    if (ret == ESP_OK) {
      ESP_LOGI(TAG, "Fleet provisioning completed successfully.");
      break;
    }
    ESP_LOGE(TAG, "Fleet provisioning failed (err=%d). Retrying in 30s...",
             ret);
    vTaskDelay(pdMS_TO_TICKS(30000));
  }

  while (1) {
    ESP_LOGI(TAG, "Connecting to device MQTT broker...");
    if (ccms_connect_device() != NULL) {
      ESP_LOGI(TAG, "Device MQTT client started successfully.");
      break;
    }
    ESP_LOGE(TAG, "Device MQTT connection failed. Retrying in 30s...");
    vTaskDelay(pdMS_TO_TICKS(30000));
  }

  ESP_LOGI(TAG,
           "Network task initialization finished. Terminating network task.");
  vTaskDelete(NULL);
}

/* ========================================================================== */
/* app_main                                                                   */
/* ========================================================================== */
void app_main(void) {
  ESP_LOGI(TAG, "================================================");
  ESP_LOGI(TAG, "CCMS 1P2W v3-GENERAL-FAULTS BOOTED");
  ESP_LOGI(TAG, "Faults: OV, UV, OL, PFl, DO, SONF, SOFF");
  ESP_LOGI(TAG, "================================================");

  esp_err_t ret = nvs_flash_init();
  if (ret == ESP_ERR_NVS_NO_FREE_PAGES ||
      ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
    ESP_ERROR_CHECK(nvs_flash_erase());
    ESP_ERROR_CHECK(nvs_flash_init());
  }

  load_credentials_from_nvs();

  s_modbus_mutex = xSemaphoreCreateMutex();
  s_relay_mutex = xSemaphoreCreateMutex();
  if (!s_modbus_mutex || !s_relay_mutex) {
    ESP_LOGE(TAG, "FATAL: Failed to create mutexes");
    while (1)
      vTaskDelay(pdMS_TO_TICKS(1000));
  }

  if (nvs_load_battery_mode()) {
    s_is_battery_mode = true;
    s_cached_rv = 0.0f;
    s_fault_voltage = 0.0f;
    s_ac_mains_failed = true;
    s_zero_voltage_polls = FAULT_PFl_ZERO_POLLS;
    s_fault[FIDX_PFl].active = true;
    ESP_LOGW(TAG, "Battery mode RESTORED from NVS");
  }

  ccms_hw_init();
  read_device_imei(s_imei, sizeof(s_imei));

  xTaskCreate(wifi_mqtt_task, "wifi_mqtt_task", 8192, NULL, 5, NULL);

  ESP_LOGI(TAG,
           "Device offline mode active (main loop started, background network "
           "init running)");
  s_modbus_start_after_us = esp_timer_get_time() + 5000000ULL;

  while (1) {
    int cmd = s_pending_relay_cmd;
    if (cmd != 0) {
      s_pending_relay_cmd = 0;
      if (cmd == 1)
        relay_on();
      else if (cmd == 2)
        relay_off();
    }

    gps_solar_update();

    uint64_t now_us = esp_timer_get_time();
    if (now_us >= s_modbus_start_after_us) {
      modbus_detect_if_needed();
    }

    sun_relay_update();

    now_us = esp_timer_get_time();
    if (now_us >= s_modbus_start_after_us) {
      update_power_failure_logic(s_cached_rv);
      check_and_run_calibration();
      if (s_force_fault_sync ||
          (now_us - s_last_fault_check_us) >= POWER_CHECK_INTERVAL_US) {
        s_last_fault_check_us = now_us;
        check_and_publish_faults(s_fault_voltage, s_fault_current);
      }
    }

    if (s_device_mqtt_connected) {
      if (!s_startup_telemetry_sent) {
        if (s_cache_valid || esp_timer_get_time() > 15000000ULL) {
          s_force_telemetry = false;
          publish_telemetry_now();
          s_startup_telemetry_sent = true;
          s_next_telemetry_epoch = next_quarter_hour_epoch();
        }
      } else {
        time_t now_epoch = time(NULL);
        if (s_next_telemetry_epoch == 0) {
          s_next_telemetry_epoch = next_quarter_hour_epoch();
        }
        if (s_force_telemetry) {
          s_force_telemetry = false;
          publish_telemetry_now();
        } else if ((s_next_telemetry_epoch > now_epoch &&
                    s_next_telemetry_epoch - now_epoch > 3600) ||
                   (now_epoch > s_next_telemetry_epoch &&
                    now_epoch - s_next_telemetry_epoch > 3600)) {
          s_next_telemetry_epoch = next_quarter_hour_epoch();
        } else if (now_epoch >= s_next_telemetry_epoch) {
          publish_telemetry_now();
          s_next_telemetry_epoch = next_quarter_hour_epoch();
        }
      }
    }

    if (s_ota_pending) {
      s_ota_pending = false;
      ota_params_t *p = malloc(sizeof(ota_params_t));
      if (p) {
        strlcpy(p->job_id, s_ota_job_id, sizeof(p->job_id));
        strlcpy(p->url, s_ota_url, sizeof(p->url));
        if (xTaskCreate(ota_flash_task, "ota", 8192, p, 5, NULL) != pdPASS) {
          free(p);
        }
      }
    }

    vTaskDelay(pdMS_TO_TICKS(500));
  }
}