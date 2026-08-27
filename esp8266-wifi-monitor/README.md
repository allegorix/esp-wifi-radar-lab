# ESP8266 Wi-Fi Packet Monitor

Real-time 2.4 GHz 802.11 packet monitor. An ESP8266 captures frames in promiscuous mode and a host bridge streams them into Wireshark.

```
ESP8266 (monitor mode, ch 1–13)
        │  UART 921600  (CH340 / CP2102)
        ▼
host/monitor.py
        ├── radiotap PCAP  → captures/*.pcap
        ├── TZSP UDP 37008 → Wireshark (Loopback)
        └── extcap         → “ESP8266 Wi-Fi packet monitor”
```

## Hardware

- ESP8266 board (NodeMCU v2/v3, Wemos D1 Mini, or generic ESP-12)
- USB data cable
- Linux host with Wireshark

The firmware uses Wi-Fi and Serial only — no extra wiring.

## Quick start

### 1. Flash the ESP8266

Arduino IDE (ESP8266 core 3.x) or Arduino CLI:

```bash
# NodeMCU 1.0 (ESP-12E). For D1 Mini: FQBN=esp8266:esp8266:d1_mini
./flash.sh
```

Firmware baud rate is **921600**. Close any serial monitor first.

### 2. Run the host bridge

```bash
pip3 install -r requirements.txt
./run.sh
```

This opens a live dashboard and a Wireshark window capturing Loopback with filter `udp port 37008`.

### 3. Watch packets in Wireshark

Packets arrive as **TZSP → IEEE 802.11**. Useful display filters:

```
wlan.ssid
wlan.fc.type_subtype == 0x0008
radiotap.dbm_antsignal > -70
```

A growing radiotap PCAP is also written under `captures/`.

## Dashboard keys

| Key | Action |
|-----|--------|
| `1`–`9` / `0` / `a` `b` `c` | Lock channel 1–13 |
| `h` | Hop channels 1–13 |
| `w` | Launch Wireshark |
| `q` | Quit |

```bash
./run.sh --channel 6          # stay on channel 6
./run.sh --plain              # log to stdout instead of TUI
./run.sh --no-wireshark       # do not spawn Wireshark
```

## Wireshark extcap

The bridge also registers as a capture interface. Symlink once, then restart Wireshark:

```bash
mkdir -p ~/.local/lib/wireshark/extcap
ln -sfn "$(pwd)/host/monitor.py" ~/.local/lib/wireshark/extcap/esp8266dump
chmod +x ~/.local/lib/wireshark/extcap/esp8266dump host/monitor.py
```

Select **ESP8266 Wi-Fi packet monitor** in Capture → Options. That path uses native IEEE 802.11 + radiotap (DLT 127).

## Protocol

Serial frames (little-endian):

```
A5 5A | uint16 n | type | body | crc8(type||body)
```

| Type | Meaning |
|------|---------|
| `0x01` | 802.11 packet (RSSI, channel, rate, captured bytes) |
| `0x02` | Hello / keepalive |
| `0x03` | Drop / sent counters |

Host commands are ASCII lines: `HOP`, `HOLD`, `CH 6`, `HOPMS 280`, `HELLO`, `STATS`.

## Limits

ESP8266 promiscuous mode is 2.4 GHz only. Management frames are truncated to about 112 bytes; data frames are mostly MAC headers (~36 bytes). This is a **monitor**, not an injector.

Use it only on networks you own or have permission to inspect.

## Layout

```
esp8266-wifi-monitor.ino   firmware
host/monitor.py            serial → Wireshark bridge
flash.sh                   compile + upload
run.sh                     start the monitor
```
