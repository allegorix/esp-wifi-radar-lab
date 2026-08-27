/*
 * ESP32 802.11 scanner + promiscuous sniffer.
 * UART 921600. Same framed protocol as the ESP8266 monitor (A5 5A ...).
 * On boot: JSON scan dump, then hop or lock channel and stream frames.
 */

#include <WiFi.h>
#include "esp_wifi.h"

static const uint32_t SERIAL_BAUD = 921600;
static const uint8_t MAGIC0 = 0xA5;
static const uint8_t MAGIC1 = 0x5A;
static const uint8_t TYPE_PACKET = 0x01;
static const uint8_t TYPE_HELLO = 0x02;
static const uint8_t TYPE_STATS = 0x03;
static const uint8_t TYPE_SCAN = 0x04;
static const uint16_t MAX_CAP = 256;
static const uint8_t RING_SLOTS = 24;
static const uint8_t CHAN_MIN = 1;
static const uint8_t CHAN_MAX = 13;

struct Slot {
  int8_t rssi;
  uint8_t channel;
  uint8_t rate;
  uint8_t sig_mode;
  uint8_t mcs;
  uint16_t orig_len;
  uint16_t cap_len;
  uint8_t data[MAX_CAP];
};

static Slot ring[RING_SLOTS];
static volatile uint8_t ring_head = 0;
static volatile uint8_t ring_tail = 0;
static volatile uint32_t g_seen = 0;
static volatile uint32_t g_drop = 0;
static volatile uint32_t g_sent = 0;
static volatile uint8_t current_channel = 6;
static bool hopping = false;
static uint16_t hop_ms = 280;
static uint32_t last_hop = 0;
static uint32_t last_hello = 0;
static uint32_t last_stats = 0;
static char cmdbuf[48];
static uint8_t cmdlen = 0;

static uint8_t crc8_update(uint8_t crc, uint8_t byte) {
  crc ^= byte;
  for (uint8_t b = 0; b < 8; b++) {
    crc = (crc & 0x80) ? (uint8_t)((crc << 1) ^ 0x07) : (uint8_t)(crc << 1);
  }
  return crc;
}

static void send_frame(uint8_t type, const uint8_t *body, uint16_t body_len) {
  uint16_t n = (uint16_t)(1 + body_len + 1);
  uint8_t hdr[5] = {MAGIC0, MAGIC1, (uint8_t)(n & 0xFF), (uint8_t)(n >> 8), type};
  uint8_t crc = crc8_update(0, type);
  for (uint16_t i = 0; i < body_len; i++) {
    crc = crc8_update(crc, body[i]);
  }
  Serial.write(hdr, 5);
  if (body_len) {
    Serial.write(body, body_len);
  }
  Serial.write(crc);
}

static void send_hello() {
  uint8_t body[24];
  memset(body, 0, sizeof(body));
  body[0] = 1;
  body[1] = CHAN_MIN;
  body[2] = CHAN_MAX;
  body[3] = current_channel;
  body[4] = hopping ? 1 : 0;
  memcpy(body + 5, "ESP32-MON", 9);
  send_frame(TYPE_HELLO, body, 24);
}

static void send_stats() {
  uint8_t body[16];
  uint32_t seen = g_seen, drop = g_drop, sent = g_sent;
  memcpy(body + 0, &seen, 4);
  memcpy(body + 4, &drop, 4);
  memcpy(body + 8, &sent, 4);
  body[12] = current_channel;
  body[13] = hopping ? 1 : 0;
  send_frame(TYPE_STATS, body, 16);
}

static void send_packet(const Slot &s) {
  uint8_t body[8 + MAX_CAP];
  body[0] = (uint8_t)s.rssi;
  body[1] = s.channel;
  body[2] = s.rate;
  body[3] = s.sig_mode;
  body[4] = s.mcs;
  body[5] = 0;
  body[6] = (uint8_t)(s.orig_len & 0xFF);
  body[7] = (uint8_t)(s.orig_len >> 8);
  uint16_t cap = s.cap_len > MAX_CAP ? MAX_CAP : s.cap_len;
  memcpy(body + 8, s.data, cap);
  send_frame(TYPE_PACKET, body, (uint16_t)(8 + cap));
  g_sent++;
}

static void IRAM_ATTR sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type) {
  if (buf == 0) {
    return;
  }
  const wifi_promiscuous_pkt_t *pkt = (const wifi_promiscuous_pkt_t *)buf;
  uint16_t cap = pkt->rx_ctrl.sig_len;
  if (cap < 10) {
    return;
  }
  uint8_t h = ring_head;
  uint8_t n = (uint8_t)((h + 1) % RING_SLOTS);
  if (n == ring_tail) {
    g_drop++;
    g_seen++;
    return;
  }
  Slot *s = &ring[h];
  s->rssi = pkt->rx_ctrl.rssi;
  s->channel = pkt->rx_ctrl.channel;
  s->rate = pkt->rx_ctrl.rate;
  s->sig_mode = pkt->rx_ctrl.sig_mode;
  s->mcs = pkt->rx_ctrl.mcs;
  s->orig_len = cap;
  if (cap > MAX_CAP) {
    cap = MAX_CAP;
  }
  s->cap_len = cap;
  memcpy(s->data, pkt->payload, cap);
  ring_head = n;
  g_seen++;
}

static void set_channel(uint8_t ch) {
  if (ch < CHAN_MIN) ch = CHAN_MIN;
  if (ch > CHAN_MAX) ch = CHAN_MAX;
  current_channel = ch;
  esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
}

static void dump_scan_json() {
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(true, true);
  delay(80);
  int n = WiFi.scanNetworks(false, true);
  Serial.printf("\n{\"type\":\"scan\",\"radio\":\"ESP32\",\"count\":%d,\"networks\":[\n", n < 0 ? 0 : n);
  for (int i = 0; i < n; i++) {
    String ssid = WiFi.SSID(i);
    ssid.replace("\\", "\\\\");
    ssid.replace("\"", "\\\"");
    uint8_t *bssid = WiFi.BSSID(i);
    Serial.printf(
      "{\"ssid\":\"%s\",\"rssi\":%d,\"channel\":%d,\"enc\":%d,\"bssid\":\"%02x:%02x:%02x:%02x:%02x:%02x\"}%s\n",
      ssid.c_str(),
      WiFi.RSSI(i),
      WiFi.channel(i),
      (int)WiFi.encryptionType(i),
      bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
      (i + 1 < n) ? "," : ""
    );
  }
  Serial.println("]}");
  WiFi.scanDelete();
}

static void handle_line(char *line) {
  if (line[0] == 0) return;
  if (strcasecmp(line, "HOP") == 0 || strcasecmp(line, "HOP ON") == 0) {
    hopping = true;
    return;
  }
  if (strcasecmp(line, "HOLD") == 0 || strcasecmp(line, "HOP OFF") == 0) {
    hopping = false;
    return;
  }
  if (strncasecmp(line, "CH ", 3) == 0) {
    hopping = false;
    set_channel((uint8_t)atoi(line + 3));
    return;
  }
  if (strncasecmp(line, "HOPMS ", 6) == 0) {
    int ms = atoi(line + 6);
    if (ms < 80) ms = 80;
    if (ms > 2000) ms = 2000;
    hop_ms = (uint16_t)ms;
    return;
  }
  if (strcasecmp(line, "HELLO") == 0) send_hello();
  if (strcasecmp(line, "STATS") == 0) send_stats();
  if (strcasecmp(line, "SCAN") == 0) dump_scan_json();
}

static void poll_commands() {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\r') continue;
    if (c == '\n') {
      cmdbuf[cmdlen] = 0;
      handle_line(cmdbuf);
      cmdlen = 0;
      continue;
    }
    if (cmdlen + 1 < sizeof(cmdbuf)) cmdbuf[cmdlen++] = c;
    else cmdlen = 0;
  }
}

void setup() {
  Serial.begin(SERIAL_BAUD);
  delay(200);
  dump_scan_json();

  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&cfg);
  esp_wifi_set_storage(WIFI_STORAGE_RAM);
  esp_wifi_set_mode(WIFI_MODE_NULL);
  esp_wifi_start();
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(&sniffer_cb);
  hopping = false;
  set_channel(6);
  send_hello();
  last_hello = millis();
}

void loop() {
  poll_commands();
  uint32_t now = millis();
  if (hopping && (now - last_hop) >= hop_ms) {
    last_hop = now;
    uint8_t next = current_channel + 1;
    if (next > CHAN_MAX) next = CHAN_MIN;
    set_channel(next);
  }
  uint8_t drained = 0;
  while (drained < 12) {
    if (ring_tail == ring_head) break;
    uint8_t t = ring_tail;
    Slot s = ring[t];
    ring_tail = (uint8_t)((t + 1) % RING_SLOTS);
    send_packet(s);
    drained++;
  }
  if ((now - last_hello) >= 4000) {
    last_hello = now;
    send_hello();
  }
  if ((now - last_stats) >= 1000) {
    last_stats = now;
    send_stats();
  }
  if (drained == 0) delay(1);
}
