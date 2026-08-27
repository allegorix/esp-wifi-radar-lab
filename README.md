# Dual ESP Wi-Fi radar lab

ESP8266 + ESP32 2.4 GHz promiscuous sniffers, a live **3D radar** visualizer, an active-scan sketch, and the Airtel_alan_8063 audit toolkit.

```
ESP8266 (CH340 / ttyUSB0) ─┐
                           ├─ UART 921600 ─► wifi-radar-3d/server.py ─► browser Three.js radar
ESP32   (CP2102 / ttyUSB1)─┘
```

## Layout

| Path | What it is |
|------|------------|
| `esp8266-wifi-monitor/` | Promiscuous firmware + `host/monitor.py` (Wireshark TZSP/pcap/extcap) |
| `esp32-wifi-monitor/` | ESP32 promiscuous firmware (same UART protocol, 256-byte frames) |
| `esp32-active-scan/` | ESP32 **active** probe-request scanner (JSON @ 115200) |
| `wifi-radar-3d/` | Live 3D radar (Flask + Three.js), both serial ports |
| `wifi-audit/` | Collector scripts + PDF reports from the lab audit |

## Hardware

- ESP8266 (NodeMCU / ESP-12E, CH340) → `/dev/ttyUSB0`
- ESP32-DevKit (CP2102) → `/dev/ttyUSB1`
- Host with Wireshark optional; Python 3 + pyserial + Flask

Confirm ports with `python3 -m serial.tools.list_ports -v` (`1A86:7523` = ESP8266, `10C4:EA60` = ESP32). You must be in group `dialout`.

## 1. Flash sniffers

Arduino CLI, ESP8266 core 3.x and `esp32:esp32` 3.x:

```bash
# ESP8266
./esp8266-wifi-monitor/flash.sh          # or:
arduino-cli compile --fqbn esp8266:esp8266:nodemcuv2 esp8266-wifi-monitor
arduino-cli upload  -p /dev/ttyUSB0 --fqbn esp8266:esp8266:nodemcuv2 esp8266-wifi-monitor

# ESP32 promiscuous
arduino-cli compile --fqbn esp32:esp32:esp32 esp32-wifi-monitor
arduino-cli upload  -p /dev/ttyUSB1 --fqbn esp32:esp32:esp32 esp32-wifi-monitor
```

Firmware baud is **921600**. ASCII commands: `HOP`, `HOLD`, `CH 6`, `HELLO`.

## 2. 3D radar

```bash
pip3 install flask pyserial    # or a venv
./wifi-radar-3d/start.sh
# open http://127.0.0.1:8766
```

Range = RSSI, height = channel 1–13, expanding rings = packets. Gold = target SSID. Buttons lock/hop both radios.

## 3. Wireshark bridge (ESP8266)

```bash
pip3 install -r esp8266-wifi-monitor/requirements.txt
./esp8266-wifi-monitor/run.sh
# or: python3 esp8266-wifi-monitor/host/monitor.py --port /dev/ttyUSB0 --plain
```

TZSP on UDP 37008; radiotap pcap under `captures/`.

## 4. Audit collector

```bash
python3 wifi-audit/collect_esp.py --port /dev/ttyUSB0 --label ESP8266 --channel 6 --seconds 40 --out /tmp/esp8266.json
```

PDFs in `wifi-audit/` document the Airtel_alan_8063 assessment (methods, commands, findings). Packet captures are **not** in this repo.

## License

Use only on networks you own or have permission to inspect.
