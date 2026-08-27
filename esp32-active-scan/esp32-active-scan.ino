/*
 * ESP32 802.11 *active* scanner (probe requests).
 * Dumps wifi_ap_record_t fields as JSON over UART 115200.
 *
 * Commands (ASCII line):
 *   SCAN     full active + directed + per-channel
 *   TARGET   directed probe for Airtel_alan_8063 only
 */

#include <WiFi.h>
#include "esp_wifi.h"

static const uint32_t SERIAL_BAUD = 115200;
static const char *TARGET_SSID = "Airtel_alan_8063";

static const char *auth_name(wifi_auth_mode_t a) {
  switch (a) {
    case WIFI_AUTH_OPEN: return "OPEN";
    case WIFI_AUTH_WEP: return "WEP";
    case WIFI_AUTH_WPA_PSK: return "WPA-PSK";
    case WIFI_AUTH_WPA2_PSK: return "WPA2-PSK";
    case WIFI_AUTH_WPA_WPA2_PSK: return "WPA-WPA2-PSK";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "WPA2-ENT";
    case WIFI_AUTH_WPA3_PSK: return "WPA3-SAE";
    case WIFI_AUTH_WPA2_WPA3_PSK: return "WPA2-WPA3";
    case WIFI_AUTH_WAPI_PSK: return "WAPI";
    case WIFI_AUTH_OWE: return "OWE";
    case WIFI_AUTH_WPA3_ENT_192: return "WPA3-ENT-192";
    default: return "OTHER";
  }
}

static const char *cipher_name(wifi_cipher_type_t c) {
  switch (c) {
    case WIFI_CIPHER_TYPE_NONE: return "NONE";
    case WIFI_CIPHER_TYPE_WEP40: return "WEP40";
    case WIFI_CIPHER_TYPE_WEP104: return "WEP104";
    case WIFI_CIPHER_TYPE_TKIP: return "TKIP";
    case WIFI_CIPHER_TYPE_CCMP: return "CCMP";
    case WIFI_CIPHER_TYPE_TKIP_CCMP: return "TKIP_CCMP";
    case WIFI_CIPHER_TYPE_GCMP: return "GCMP";
    case WIFI_CIPHER_TYPE_GCMP256: return "GCMP256";
    default: return "UNKNOWN";
  }
}

static const char *bw_name(wifi_bandwidth_t b) {
  switch (b) {
    case WIFI_BW20: return "20";
    case WIFI_BW40: return "40";
    case WIFI_BW80: return "80";
    case WIFI_BW160: return "160";
    default: return "unk";
  }
}

static void json_escape_ssid(const uint8_t *ssid) {
  for (int i = 0; i < 32 && ssid[i]; i++) {
    char c = (char)ssid[i];
    if (c == '"' || c == '\\') {
      Serial.print('\\');
    }
    if (c >= 32 && c < 127) {
      Serial.print(c);
    } else {
      Serial.printf("\\u%04x", (unsigned)(uint8_t)c);
    }
  }
}

static void dump_records(const char *round_name, int n) {
  Serial.printf("{\"round\":\"%s\",\"count\":%d,\"aps\":[\n", round_name, n < 0 ? 0 : n);
  for (int i = 0; i < n; i++) {
    wifi_ap_record_t *r = (wifi_ap_record_t *)WiFi.getScanInfoByIndex(i);
    if (!r) {
      continue;
    }
    Serial.print(" {");
    Serial.print("\"ssid\":\"");
    json_escape_ssid(r->ssid);
    Serial.printf(
      "\",\"bssid\":\"%02x:%02x:%02x:%02x:%02x:%02x\""
      ",\"ch\":%u,\"second\":%d,\"rssi\":%d"
      ",\"auth\":\"%s\",\"auth_i\":%d"
      ",\"pair\":\"%s\",\"group\":\"%s\""
      ",\"bw\":\"%s\""
      ",\"phy\":\"%s%s%s%s%s%s%s\""
      ",\"wps\":%s,\"ftm_r\":%s,\"ftm_i\":%s"
      ",\"country\":\"%.2s\",\"schan\":%u,\"nchan\":%u,\"txpwr\":%d"
      "}%s\n",
      r->bssid[0], r->bssid[1], r->bssid[2], r->bssid[3], r->bssid[4], r->bssid[5],
      r->primary, (int)r->second, (int)r->rssi,
      auth_name(r->authmode), (int)r->authmode,
      cipher_name(r->pairwise_cipher), cipher_name(r->group_cipher),
      bw_name(r->bandwidth),
      r->phy_11b ? "b" : "",
      r->phy_11g ? "g" : "",
      r->phy_11n ? "n" : "",
      r->phy_11a ? "a" : "",
      r->phy_11ac ? "ac" : "",
      r->phy_11ax ? "ax" : "",
      r->phy_lr ? "lr" : "",
      r->wps ? "true" : "false",
      r->ftm_responder ? "true" : "false",
      r->ftm_initiator ? "true" : "false",
      r->country.cc,
      r->country.schan,
      r->country.nchan,
      (int)r->country.max_tx_power,
      (i + 1 < n) ? "," : ""
    );
  }
  Serial.println("]}");
  WiFi.scanDelete();
}

static int active_scan(uint8_t channel, const char *ssid, uint32_t ms) {
  return WiFi.scanNetworks(false, true, false, ms, channel, ssid, nullptr);
}

static void run_full() {
  Serial.println("{\"type\":\"active_scan_start\",\"radio\":\"ESP32\",\"mode\":\"active_probe\"}");

  int n = active_scan(0, nullptr, 350);
  dump_records("full_hidden", n);

  n = active_scan(0, TARGET_SSID, 400);
  dump_records("directed_ssid", n);

  uint8_t bssid_t[6] = {0x8c, 0xa3, 0x99, 0xf1, 0x01, 0xa1};
  n = WiFi.scanNetworks(false, true, false, 400, 6, TARGET_SSID, bssid_t);
  dump_records("directed_bssid_ch6", n);

  for (uint8_t ch = 1; ch <= 13; ch++) {
    char name[16];
    snprintf(name, sizeof(name), "ch%u", ch);
    n = active_scan(ch, nullptr, 220);
    dump_records(name, n);
  }

  Serial.println("{\"type\":\"active_scan_done\"}");
}

void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(400);
  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(true, true);
  delay(100);

  wifi_country_t country = {};
  country.cc[0] = 'I';
  country.cc[1] = 'N';
  country.cc[2] = '\0';
  country.schan = 1;
  country.nchan = 13;
  country.max_tx_power = 20;
  country.policy = WIFI_COUNTRY_POLICY_MANUAL;
  esp_wifi_set_country(&country);

  Serial.println("{\"type\":\"ready\",\"fw\":\"ESP32-ACTIVE\"}");
  run_full();
}

void loop() {
  static char buf[40];
  static uint8_t n = 0;
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\r') continue;
    if (c == '\n') {
      buf[n] = 0;
      n = 0;
      if (strcasecmp(buf, "SCAN") == 0 || strcasecmp(buf, "TARGET") == 0) {
        run_full();
      }
      continue;
    }
    if (n + 1 < sizeof(buf)) buf[n++] = c;
    else n = 0;
  }
  delay(20);
}
