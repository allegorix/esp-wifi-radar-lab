/*
 * ESP8266 promiscuous 802.11 sniffer.
 * Streams captured frames over UART for the host Wireshark bridge.
 *
 * Baud: 921600
 * Protocol: 0xA5 0x5A | uint16 n | type | body | crc8(type..body)
 */

#include <ESP8266WiFi.h>
extern "C" {
#include "user_interface.h"
}

static const uint32_t SERIAL_BAUD = 921600;
static const uint8_t MAGIC0 = 0xA5;
static const uint8_t MAGIC1 = 0x5A;
static const uint8_t TYPE_PACKET = 0x01;
static const uint8_t TYPE_HELLO = 0x02;
static const uint8_t TYPE_STATS = 0x03;

static const uint8_t CHAN_MIN = 1;
static const uint8_t CHAN_MAX = 13;
static const uint16_t MAX_CAP = 112;
static const uint8_t RING_SLOTS = 16;

struct __attribute__((packed)) RxControl {
  signed rssi : 8;
  unsigned rate : 4;
  unsigned is_group : 1;
  unsigned : 1;
  unsigned sig_mode : 2;
  unsigned legacy_length : 12;
  unsigned damatch0 : 1;
  unsigned damatch1 : 1;
  unsigned bssidmatch0 : 1;
  unsigned bssidmatch1 : 1;
  unsigned MCS : 7;
  unsigned CWB : 1;
  unsigned HT_length : 16;
  unsigned Smoothing : 1;
  unsigned Not_Sounding : 1;
  unsigned : 1;
  unsigned Aggregation : 1;
  unsigned STBC : 2;
  unsigned FEC_CODING : 1;
  unsigned SGI : 1;
  unsigned rxend_state : 8;
  unsigned ampdu_cnt : 8;
  unsigned channel : 4;
  unsigned : 12;
};

struct __attribute__((packed)) SnifferBuf {
  RxControl rx_ctrl;
  uint8_t buf[36];
  uint16_t cnt;
  uint16_t len;
  uint16_t seq;
  uint8_t address3[6];
};

struct __attribute__((packed)) SnifferBuf2 {
  RxControl rx_ctrl;
  uint8_t buf[112];
  uint16_t cnt;
  uint16_t len;
};

static_assert(sizeof(RxControl) == 12, "RxControl must be 12 bytes");
static_assert(sizeof(SnifferBuf2) == 128, "SnifferBuf2 must be 128 bytes");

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

static volatile uint8_t current_channel = 1;
static bool hopping = true;
static uint16_t hop_ms = 280;
static uint32_t last_hop = 0;
static uint32_t last_hello = 0;
static uint32_t last_stats = 0;
static char cmdbuf[40];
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
  uint8_t hdr[5];
  hdr[0] = MAGIC0;
  hdr[1] = MAGIC1;
  hdr[2] = (uint8_t)(n & 0xFF);
  hdr[3] = (uint8_t)(n >> 8);
  hdr[4] = type;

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
  body[0] = 1;  // proto version
  body[1] = CHAN_MIN;
  body[2] = CHAN_MAX;
  body[3] = current_channel;
  body[4] = hopping ? 1 : 0;
  memcpy(body + 5, "ESP8266-MON", 11);
  send_frame(TYPE_HELLO, body, 24);
}

static void send_stats() {
  uint8_t body[16];
  uint32_t seen = g_seen;
  uint32_t drop = g_drop;
  uint32_t sent = g_sent;
  memcpy(body + 0, &seen, 4);
  memcpy(body + 4, &drop, 4);
  memcpy(body + 8, &sent, 4);
  body[12] = current_channel;
  body[13] = hopping ? 1 : 0;
  body[14] = 0;
  body[15] = 0;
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
  uint16_t cap = s.cap_len;
  if (cap > MAX_CAP) {
    cap = MAX_CAP;
  }
  memcpy(body + 8, s.data, cap);
  send_frame(TYPE_PACKET, body, (uint16_t)(8 + cap));
  g_sent++;
}

static void IRAM_ATTR enqueue_rx(const RxControl *rx, const uint8_t *payload,
                                 uint16_t cap, uint16_t orig) {
  uint8_t h = ring_head;
  uint8_t n = (uint8_t)((h + 1) % RING_SLOTS);
  if (n == ring_tail) {
    g_drop++;
    g_seen++;
    return;
  }
  Slot *s = &ring[h];
  s->rssi = (int8_t)rx->rssi;
  s->channel = (uint8_t)rx->channel;
  if (s->channel < CHAN_MIN || s->channel > CHAN_MAX) {
    s->channel = current_channel;
  }
  s->rate = (uint8_t)rx->rate;
  s->sig_mode = (uint8_t)rx->sig_mode;
  s->mcs = (uint8_t)rx->MCS;
  s->orig_len = orig;
  if (cap > MAX_CAP) {
    cap = MAX_CAP;
  }
  s->cap_len = cap;
  memcpy(s->data, payload, cap);
  ring_head = n;
  g_seen++;
}

static void IRAM_ATTR sniffer_cb(uint8_t *buf, uint16_t len) {
  if (buf == 0 || len < 12) {
    return;
  }
  const RxControl *rx = (const RxControl *)buf;
  const uint8_t *payload = 0;
  uint16_t cap = 0;
  uint16_t orig = 0;

  if (len == 128) {
    const SnifferBuf2 *p = (const SnifferBuf2 *)buf;
    payload = p->buf;
    orig = p->len;
    cap = 112;
    if (orig > 0 && orig < cap) {
      cap = orig;
    }
    if (orig == 0) {
      orig = cap;
    }
  } else {
    payload = buf + sizeof(RxControl);
    cap = (uint16_t)(len - sizeof(RxControl));
    if (cap > 36) {
      cap = 36;
    }
    orig = rx->sig_mode ? rx->HT_length : rx->legacy_length;
    if (orig == 0) {
      orig = cap;
    }
  }
  if (payload == 0 || cap < 10) {
    return;
  }
  enqueue_rx(rx, payload, cap, orig);
}

static void set_channel(uint8_t ch) {
  if (ch < CHAN_MIN) {
    ch = CHAN_MIN;
  }
  if (ch > CHAN_MAX) {
    ch = CHAN_MAX;
  }
  current_channel = ch;
  wifi_set_channel(ch);
}

static void handle_line(char *line) {
  if (line[0] == 0) {
    return;
  }
  if (strcasecmp(line, "HOP") == 0 || strcasecmp(line, "HOP ON") == 0) {
    hopping = true;
    return;
  }
  if (strcasecmp(line, "HOLD") == 0 || strcasecmp(line, "HOP OFF") == 0) {
    hopping = false;
    return;
  }
  if (strncasecmp(line, "CH ", 3) == 0) {
    int ch = atoi(line + 3);
    hopping = false;
    set_channel((uint8_t)ch);
    return;
  }
  if (strncasecmp(line, "HOPMS ", 6) == 0) {
    int ms = atoi(line + 6);
    if (ms < 80) {
      ms = 80;
    }
    if (ms > 2000) {
      ms = 2000;
    }
    hop_ms = (uint16_t)ms;
    return;
  }
  if (strcasecmp(line, "HELLO") == 0) {
    send_hello();
    return;
  }
  if (strcasecmp(line, "STATS") == 0) {
    send_stats();
    return;
  }
}

static void poll_commands() {
  while (Serial.available()) {
    char c = (char)Serial.read();
    if (c == '\r') {
      continue;
    }
    if (c == '\n') {
      cmdbuf[cmdlen] = 0;
      handle_line(cmdbuf);
      cmdlen = 0;
      continue;
    }
    if (cmdlen + 1 < sizeof(cmdbuf)) {
      cmdbuf[cmdlen++] = c;
    } else {
      cmdlen = 0;
    }
  }
}

static bool led_ok() {
#ifdef LED_BUILTIN
  return LED_BUILTIN != 1 && LED_BUILTIN != 3;
#else
  return false;
#endif
}

void setup() {
  Serial.begin(SERIAL_BAUD);
  Serial.setRxBufferSize(512);
  Serial.setDebugOutput(false);
  delay(200);
  while (Serial.available()) {
    Serial.read();
  }

  if (led_ok()) {
    pinMode(LED_BUILTIN, OUTPUT);
    digitalWrite(LED_BUILTIN, HIGH);
  }

  WiFi.persistent(false);
  WiFi.mode(WIFI_STA);
  WiFi.disconnect(true);
  delay(50);
  wifi_set_opmode(STATION_MODE);
  wifi_set_sleep_type(NONE_SLEEP_T);

  wifi_promiscuous_enable(0);
  wifi_set_promiscuous_rx_cb(sniffer_cb);
  wifi_promiscuous_enable(1);
  set_channel(1);

  send_hello();
  last_hello = millis();
}

void loop() {
  poll_commands();

  uint32_t now = millis();
  if (hopping && (now - last_hop) >= hop_ms) {
    last_hop = now;
    uint8_t next = current_channel + 1;
    if (next > CHAN_MAX) {
      next = CHAN_MIN;
    }
    set_channel(next);
  }

  uint8_t drained = 0;
  while (drained < 8) {
    if (ring_tail == ring_head) {
      break;
    }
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

  if (led_ok()) {
    bool activity = drained > 0;
    digitalWrite(LED_BUILTIN, activity ? LOW : HIGH);
  }

  if (drained == 0) {
    delay(1);
  }
  yield();
}
