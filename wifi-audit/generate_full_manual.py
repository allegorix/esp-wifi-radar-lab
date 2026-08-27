#!/usr/bin/env python3
"""Full technical audit manual: hardware, commands/scripts in order, findings."""

from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

OUT = Path("/home/control/Arduino/wifi-audit-airtel-alan-8063")
PDF = OUT / "Airtel_alan_8063_Technical_Audit_Manual.pdf"

NAVY = colors.HexColor("#1a2332")
TEAL = colors.HexColor("#1f6f8b")
ROW = colors.HexColor("#eef4f7")
HEAD = colors.HexColor("#d5e8f0")
CODEBG = colors.HexColor("#f4f1ea")
CRIT = colors.HexColor("#fee2e2")
HIGH = colors.HexColor("#ffedd5")
MED = colors.HexColor("#fef9c3")
LOW = colors.HexColor("#dcfce7")
INFO = colors.HexColor("#e0f2fe")


def styles():
    s = getSampleStyleSheet()
    s.add(ParagraphStyle("CoverTitle", fontName="Times-Bold", fontSize=20, leading=24, textColor=NAVY, alignment=TA_CENTER, spaceAfter=8))
    s.add(ParagraphStyle("CoverSub", fontName="Times-Italic", fontSize=11, leading=15, textColor=TEAL, alignment=TA_CENTER, spaceAfter=5))
    s.add(ParagraphStyle("Meta", fontName="Times-Roman", fontSize=10, leading=13, alignment=TA_CENTER, textColor=NAVY, spaceAfter=3))
    s.add(ParagraphStyle("H1c", fontName="Times-Bold", fontSize=13, leading=16, textColor=NAVY, spaceBefore=11, spaceAfter=5))
    s.add(ParagraphStyle("H2c", fontName="Times-Bold", fontSize=11, leading=14, textColor=TEAL, spaceBefore=8, spaceAfter=4))
    s.add(ParagraphStyle("H3c", fontName="Times-Bold", fontSize=10, leading=13, textColor=NAVY, spaceBefore=6, spaceAfter=3))
    s.add(ParagraphStyle("BodyJ", fontName="Times-Roman", fontSize=9.5, leading=13, alignment=TA_JUSTIFY, spaceAfter=5))
    s.add(ParagraphStyle("BodyL", fontName="Times-Roman", fontSize=9.5, leading=13, alignment=TA_LEFT, spaceAfter=4))
    s.add(ParagraphStyle("Cell", fontName="Times-Roman", fontSize=8, leading=10.5, textColor=NAVY))
    s.add(ParagraphStyle("CellB", fontName="Times-Bold", fontSize=8, leading=10.5, textColor=NAVY))
    s.add(ParagraphStyle("Foot", fontName="Times-Italic", fontSize=8, leading=10, textColor=colors.HexColor("#555555")))
    s.add(ParagraphStyle("BulletBody", fontName="Times-Roman", fontSize=9.5, leading=12.5, leftIndent=10, spaceAfter=2))
    s.add(ParagraphStyle("CmdCode", fontName="Courier", fontSize=7.2, leading=9.2, textColor=NAVY, backColor=CODEBG, leftIndent=4, rightIndent=4, spaceBefore=2, spaceAfter=4))
    return s


def header_footer(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(NAVY)
    canvas.rect(0, letter[1] - 26, letter[0], 26, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Times-Roman", 8)
    canvas.drawString(50, letter[1] - 16, "Technical audit manual  |  SSID Airtel_alan_8063  |  Hardware, commands, findings")
    canvas.setFillColor(TEAL)
    canvas.rect(0, 0, letter[0], 28, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Times-Roman", 8)
    canvas.drawString(50, 12, "Owner-authorized. No PSK recovery. Commands are for this lab topology.")
    canvas.drawRightString(letter[0] - 50, 12, f"Page {doc.page}")
    canvas.restoreState()


def P(text, st, name="BodyJ"):
    return Paragraph(text, st[name])


def cell(text, st, bold=False):
    t = str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return Paragraph(t, st["CellB"] if bold else st["Cell"])


def table(headers, rows, widths, st, severity_col=None):
    data = [[cell(h, st, True) for h in headers]]
    for r in rows:
        data.append([cell(c, st) for c in r])
    t = Table(data, colWidths=widths, repeatRows=1)
    cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), HEAD),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#9bb8c4")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 2.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
    ]
    for i, r in enumerate(rows, start=1):
        if i % 2 == 0:
            cmds.append(("BACKGROUND", (0, i), (-1, i), ROW))
        if severity_col is not None:
            sev = str(r[severity_col]).upper()
            bg = {"CRITICAL": CRIT, "HIGH": HIGH, "MEDIUM": MED, "LOW": LOW, "INFO": INFO}.get(sev)
            if bg:
                cmds.append(("BACKGROUND", (0, i), (-1, i), bg))
    t.setStyle(TableStyle(cmds))
    return t


def code(text, st):
    return Preformatted(text.strip("\n"), st["CmdCode"])


def cmd_block(st, title, why, how, cmd, look):
    bits = [
        P(title, st, "H3c"),
        P(f"<b>Why:</b> {why}", st, "BodyL"),
        P(f"<b>How:</b> {how}", st, "BodyL"),
        code(cmd, st),
        P(f"<b>What to look for:</b> {look}", st, "BodyL"),
    ]
    return bits


def build():
    st = styles()
    story = []

    story.append(Spacer(1, 0.9 * inch))
    story.append(P("WIRELESS NETWORK TECHNICAL AUDIT MANUAL", st, "CoverTitle"))
    story.append(P("SSID: Airtel_alan_8063", st, "CoverSub"))
    story.append(P("Hardware inventory, ordered command/script catalog, and findings", st, "CoverSub"))
    story.append(Spacer(1, 0.2 * inch))
    story.append(P("Date: 27 August 2026 (IST)  |  Lab host: Kali Linux (control)", st, "Meta"))
    story.append(P("Sensors: ESP8266EX + ESP32-D0WD-V3 + host wlan0 (5 GHz) + host wlan1 (2.4 GHz)", st, "Meta"))
    story.append(P("Classification: owner-authorized / confidential", st, "Meta"))
    story.append(Spacer(1, 0.25 * inch))
    story.append(P(
        "This manual documents the exact hardware, firmware, scripts, and shell commands used to audit "
        "the home ESS <b>Airtel_alan_8063</b>. Steps are listed in the order they were (and should be) run. "
        "Each command includes purpose, usage, and the output that mattered. "
        "Work was passive 802.11 observation plus owner-authorized ESP32 probe requests and an owner-STA reconnect "
        "to capture the WPA2 4-way handshake. No third-party deauth, no PSK recovery, no WPS PIN attack.",
        st))

    # 1 purpose
    story.append(P("1. Purpose and rules of engagement", st, "H1c"))
    story.append(P(
        "Goal: inventory RF and security configuration of the auditor's own dual-band Airtel fiber gateway, "
        "identify associated stations, and record a complete WPA2 handshake from the auditor's own 2.4 GHz client. "
        "Out of scope: password cracking, WAN exploitation, WPS brute force, and attacking neighboring SSIDs.",
        st))
    story.append(P("2. Hardware used", st, "H1c"))
    story.append(P(
        "Four radios and two USB-UART bridges sat on one desk. The ESP modules only hear <b>2.4 GHz</b>. "
        "The host's built-in NIC provided the 5 GHz view. USB IDs came from <font face='Courier'>lsusb</font>.",
        st))

    story.append(P("2.1 Target access point (device under test)", st, "H2c"))
    story.append(table(
        ["Item", "Value"],
        [
            ["Device class", "Airtel fiber ONU / home gateway (ISP CPE)"],
            ["SSID (ESS)", "Airtel_alan_8063 (same name on 2.4 and 5 GHz — band steering)"],
            ["OEM OUI", "8C:A3:99 Servercom (India) Private Limited"],
            ["2.4 GHz BSSID", "8c:a3:99:f1:01:a1  — channel 6 (2437 MHz), 20 MHz, HT"],
            ["5 GHz BSSID", "8c:a3:99:f1:01:a2  — channel 161 (5805 MHz), 80 MHz VHT, centre 5775 MHz"],
            ["LAN / Ethernet MAC", "8c:a3:99:f1:01:a0  — also seen as a 2.4 GHz virtual TA"],
            ["Hidden 5 GHz BSS", "8e:a3:99:f1:01:a2 (U/L bit set), WPA2-CCMP only"],
            ["LAN IPv4", "192.168.1.1  DNS + default gateway"],
            ["Admin UI", "HTTPS, Server Boa/0.94.13, Airtel-style ONT SPA"],
            ["TLS", "Self-signed, C=CN ST=JS O=My Company Ltd CN=192.168.1.1 (2018-2048)"],
        ],
        [1.7 * inch, 5.8 * inch],
        st,
    ))

    story.append(P("2.2 ESP8266 sniffer", st, "H2c"))
    story.append(P(
        "Cheap 2.4 GHz microcontroller used as a promiscuous 802.11 monitor. It cannot join 5 GHz and the Espressif "
        "promiscuous callback truncates frames (management ~112 bytes, data mostly 36-byte MAC headers). "
        "That is enough for SSID, BSSID, RSSI, frame type, and station MACs. It is <b>not</b> enough for a full EAPOL handshake.",
        st))
    story.append(table(
        ["Item", "Value"],
        [
            ["SoC", "ESP8266EX (identified by esptool during flash)"],
            ["Board class", "NodeMCU / ESP-12E style, 4 MB flash (auto-detected)"],
            ["Crystal", "26 MHz"],
            ["Module MAC", "48:3f:da:36:57:62"],
            ["USB-UART", "QinHeng CH340, USB ID 1a86:7523, product USB2.0-Ser!"],
            ["Linux device", "/dev/ttyUSB0  (group dialout)"],
            ["USB location", "Bus 003, hub port 3-2.4"],
            ["Firmware", "esp8266-wifi-monitor.ino  (ESP8266-MON), Arduino core 3.1.2"],
            ["FQBN", "esp8266:esp8266:nodemcuv2"],
            ["UART", "921600 8N1, framed binary A5 5A ... crc8"],
            ["Role in audit", "Long hop capture + channel-6 lock for beacons and STA inventory"],
        ],
        [1.7 * inch, 5.8 * inch],
        st,
    ))

    story.append(P("2.3 ESP32 sniffer / active scanner", st, "H2c"))
    story.append(P(
        "Second 2.4 GHz radio. Promiscuous mode on ESP32 returns longer payloads (this firmware kept 256 bytes; original frame ~326), "
        "which is why RSN/HT/WMM IEs and the full 4-way handshake were taken here, not on the ESP8266. "
        "Factory firmware had advertised an <b>open SoftAP ESP_A22879</b> on channel 1 (BSSID STA+1); that was replaced.",
        st))
    story.append(table(
        ["Item", "Value"],
        [
            ["SoC", "ESP32-D0WD-V3 revision 3.1 (Wi-Fi + BT, dual-core 240 MHz, LP core)"],
            ["Crystal", "40 MHz"],
            ["Flash", "4 MB (esptool manufacturer 5e, device 4016)"],
            ["STA MAC", "1c:c3:ab:a2:28:78"],
            ["SoftAP MAC (stock)", "1c:c3:ab:a2:28:79  (SSID ESP_A22879, open, ch 1)"],
            ["USB-UART", "Silicon Labs CP2102, USB ID 10c4:ea60, serial 0001"],
            ["Linux device", "/dev/ttyUSB1"],
            ["USB location", "Bus 003, hub port 3-2.1"],
            ["Firmware A", "esp32-wifi-monitor.ino  (ESP32-MON) @ 921600 — promiscuous"],
            ["Firmware B", "esp32-active-scan.ino  (ESP32-ACTIVE) @ 115200 — probe requests"],
            ["FQBN", "esp32:esp32:esp32  (Arduino-ESP32 3.3.11)"],
            ["Role in audit", "Full IEs, active scan (WPS/ciphers/PHY), EAPOL M1-M4 capture"],
        ],
        [1.7 * inch, 5.8 * inch],
        st,
    ))

    story.append(P("2.4 Host computer (auditor station)", st, "H2c"))
    story.append(table(
        ["Item", "Value"],
        [
            ["OS", "Kali Linux, kernel 7.0.12+kali-amd64, user control"],
            ["wlan0", "d0:39:57:a9:6f:13 — associated to 5 GHz BSSID :a2, ch 161/80 MHz, IPv4 192.168.1.14, signal ~-64 dBm"],
            ["wlan1", "3c:33:32:cf:be:bc — USB Realtek RTL8192EU (0bda:818b), associated to 2.4 GHz :a1 ch 6, IPv4 192.168.1.13, ~-52 dBm"],
            ["wlan1 role", "Managed-mode client AND the STA used to generate the handshake (nmcli disconnect/connect)"],
            ["Other USB", "RTL8153 Gigabit Ethernet (unused), TP-Link UB500 BT, Logitech receiver, laptop camera"],
            ["Capture tools", "Wireshark / tshark / dumpcap 4.6.6 (group wireshark, cap_net_raw on dumpcap)"],
            ["Build tools", "arduino-cli 1.5.1 bundled in Arduino IDE 2.3.10; pyserial 3.5; nmap 7.99; nmcli; openssl; curl"],
        ],
        [1.7 * inch, 5.8 * inch],
        st,
    ))

    story.append(P("2.5 How the radios were wired", st, "H2c"))
    story.append(P(
        "Both ESP boards plug into a USB hub on the same PC. CH340 enumerates first as ttyUSB0 (ESP8266); CP2102 as ttyUSB1 (ESP32). "
        "If you unplug/replug, names can swap — always confirm with <font face='Courier'>python3 -m serial.tools.list_ports -v</font> "
        "looking for 1A86:7523 vs 10C4:EA60. The host stays associated to the target SSID on both NICs so 5 GHz IEs and LAN ARP still work. "
        "Do not put wlan0 in monitor mode for this procedure; it would drop the 5 GHz session. Handshake generation only bounces wlan1.",
        st))

    story.append(P("3. Directory layout", st, "H1c"))
    story.append(code("""
~/Arduino/esp8266-wifi-monitor/     ESP8266 firmware + host/monitor.py + flash.sh + run.sh
~/Arduino/esp32-wifi-monitor/       ESP32 promiscuous firmware (921600)
~/Arduino/esp32-active-scan/        ESP32 active-probe firmware (115200)
~/Arduino/wifi-audit-airtel-alan-8063/
    collect_esp.py                  timed serial->pcap collector
    generate_report.py              findings PDF
    generate_full_manual.py         this manual
    raw/                            pcaps, JSON, handshake, nmcli dumps
    Airtel_alan_8063_WiFi_Audit_Report.pdf
    Airtel_alan_8063_Technical_Audit_Manual.pdf
""", st))

    story.append(P("4. Ordered procedure (commands and scripts)", st, "H1c"))
    story.append(P(
        "Run these as user <font face='Courier'>control</font> (dialout + wireshark groups). Close Arduino Serial Monitor and any other program on the USB ports first. "
        "Set <font face='Courier'>CLI</font> to your arduino-cli binary. Paths below match this lab.",
        st))

    story.extend(cmd_block(
        st,
        "Step 1 — See USB devices",
        "Confirm both ESP dongles and the Realtek WLAN stick are enumerated.",
        "Run in a terminal. CH340 = ESP8266, CP2102 = ESP32, 0bda:818b = wlan1.",
        "lsusb",
        "Lines for 1a86:7523 (CH340), 10c4:ea60 (CP2102), 0bda:818b (RTL8192EU).",
    ))
    story.extend(cmd_block(
        st,
        "Step 2 — Map serial ports",
        "Bind ttyUSB* to a board before flashing the wrong one.",
        "Requires pyserial. Use the HWID, not the tty number.",
        "python3 -m serial.tools.list_ports -v\nls -l /dev/ttyUSB*",
        "/dev/ttyUSB0 ... VID:PID=1A86:7523  and  /dev/ttyUSB1 ... VID:PID=10C4:EA60",
    ))
    story.extend(cmd_block(
        st,
        "Step 3 — Host Wi-Fi association",
        "Learn which NIC is on 2.4 GHz vs 5 GHz and the BSSIDs/channels of Airtel_alan_8063.",
        "No extra privileges if already connected via NetworkManager.",
        "iw dev\niw dev wlan0 link\niw dev wlan1 link\nnmcli -t -f DEVICE,STATE,CONNECTION dev",
        "wlan0: ch 161 80 MHz BSSID :a2. wlan1: ch 6 20 MHz BSSID :a1. Both SSID Airtel_alan_8063.",
    ))
    story.extend(cmd_block(
        st,
        "Step 4 — Station / PMF / bitrate dump",
        "See whether 802.11w (MFP) was negotiated and how healthy the link is.",
        "Run while associated. 'MFP: no' is a finding.",
        "iw dev wlan0 station dump\niw dev wlan1 station dump",
        "authorized/authenticated yes; MFP no; 5 GHz RX ~VHT-MCS6 80 MHz 2 SS; 2.4 GHz MCS 7-12.",
    ))

    story.append(P("Step 5 — Flash ESP8266 monitor firmware", st, "H3c"))
    story.append(P(
        "<b>Why:</b> Put the ESP8266 into promiscuous mode and stream frames over UART. "
        "<b>How:</b> From the sketch folder, or use flash.sh which locates arduino-cli. Board FQBN nodemcuv2 is correct for most CH340 NodeMCU clones even if the silkscreen differs, because this sketch uses only Serial+WiFi.",
        st, "BodyL"))
    story.append(code("""
export ARDUINO_DIRECTORIES_DATA=$HOME/.arduino15
export ARDUINO_DIRECTORIES_USER=$HOME/Arduino
CLI=$HOME/Downloads/arduino-ide_2.3.10_Linux_64bit/resources/app/lib/backend/resources/arduino-cli
# or:  ~/Arduino/esp8266-wifi-monitor/flash.sh
$CLI compile --fqbn esp8266:esp8266:nodemcuv2 ~/Arduino/esp8266-wifi-monitor
$CLI upload  -p /dev/ttyUSB0 --fqbn esp8266:esp8266:nodemcuv2 ~/Arduino/esp8266-wifi-monitor
""", st))
    story.append(P(
        "<b>What to look for:</b> Chip is ESP8266EX, 4 MB flash, Hash of data verified, Hard resetting. After boot the firmware speaks 921600 baud.",
        st, "BodyL"))

    story.append(P("Step 6 — Optional live dashboard into Wireshark", st, "H3c"))
    story.append(P(
        "<b>Why:</b> Stream radiotap frames to a FIFO/pcap and TZSP UDP 37008. "
        "<b>How:</b> Only one process may own ttyUSB0. Keys in the TUI: 1-9/0/a/b/c lock channels, h hop, q quit.",
        st, "BodyL"))
    story.append(code("""
# TUI + optional Wireshark on loopback udp/37008
~/Arduino/esp8266-wifi-monitor/run.sh
# or log-only:
python3 ~/Arduino/esp8266-wifi-monitor/host/monitor.py --port /dev/ttyUSB0 --plain --no-wireshark
# useful flags: --channel 6 --save /tmp/live.pcap --tzsp-port 37008 --no-tzsp
""", st))
    story.append(P(
        "<b>What to look for:</b> Line firmware OK / ESP8266 sniffer online, pkt/s non-zero, SSID Airtel_alan_8063 in recent frames. "
        "Wireshark: capture lo, filter udp port 37008 (TZSP).",
        st, "BodyL"))

    story.append(P("Step 7 — Host AP survey (nmcli)", st, "H3c"))
    story.append(P(
        "<b>Why:</b> Full RSN/WPA flags, bandwidth, and 5 GHz view that ESP chips cannot see. "
        "<b>How:</b> Does not need sudo. iw scan did need root on this host and was skipped.",
        st, "BodyL"))
    story.append(code("""
nmcli dev wifi rescan
nmcli -f IN-USE,BSSID,SSID,CHAN,FREQ,BANDWIDTH,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS,DEVICE \\
      dev wifi list
nmcli -f 802-11-wireless-security.key-mgmt,802-11-wireless-security.pmf,\\
802-11-wireless.ssid connection show 'Airtel_alan_8063'
""", st))
    story.append(P(
        "<b>What to look for:</b> Target rows WPA1 WPA2, pair_tkip pair_ccmp group_tkip psk on both :a1 and :a2. "
        "Hidden 8e:a3:99:f1:01:a2 WPA2 CCMP only. Neighbor Shiyas -2.4 G on ch 6 40 MHz.",
        st, "BodyL"))

    story.append(P("Step 8 — Identify the ESP32 before flashing", st, "H3c"))
    story.append(P(
        "<b>Why:</b> Confirm SoC, MAC, flash size. Stock firmware may still be an open AP. "
        "<b>How:</b> esptool from the ESP8266 Arduino package talks to ESP32 as well. This resets the board via DTR/RTS.",
        st, "BodyL"))
    story.append(code("""
python3 ~/.arduino15/packages/esp8266/hardware/esp8266/3.1.2/tools/esptool/esptool.py \\
  --port /dev/ttyUSB1 chip_id
python3 ~/.arduino15/packages/esp8266/hardware/esp8266/3.1.2/tools/esptool/esptool.py \\
  --port /dev/ttyUSB1 flash_id
""", st))
    story.append(P(
        "<b>What to look for:</b> ESP32-D0WD-V3, MAC 1c:c3:ab:a2:28:78, 4 MB. If nmcli still shows SSID ESP_A22879 security --, factory SoftAP is up.",
        st, "BodyL"))

    story.append(P("Step 9 — Install Arduino-ESP32 core and flash promiscuous firmware", st, "H3c"))
    story.append(P(
        "<b>Why:</b> Need ESP32 promiscuous API for 256-byte frames and EAPOL. First install is several hundred MB of chip libraries. "
        "<b>How:</b> extra URL already added to arduino-cli in this lab. FQBN esp32:esp32:esp32 matches a generic CP2102 DevKit.",
        st, "BodyL"))
    story.append(code("""
$CLI config add board_manager.additional_urls \\
  https://raw.githubusercontent.com/espressif/arduino-esp32/gh-pages/package_esp32_index.json
$CLI core update-index
$CLI core install esp32:esp32
$CLI compile --fqbn esp32:esp32:esp32 ~/Arduino/esp32-wifi-monitor
$CLI upload  -p /dev/ttyUSB1 --fqbn esp32:esp32:esp32 ~/Arduino/esp32-wifi-monitor
""", st))
    story.append(P(
        "<b>What to look for:</b> Chip type ESP32-D0WD-V3, Hash of data verified. After reset, open 921600 baud; firmware hello string ESP32-MON. Open SoftAP ESP_A22879 should disappear on the next nmcli rescan.",
        st, "BodyL"))

    story.append(P("Step 10 — Timed BSS collector (both ESPs)", st, "H3c"))
    story.append(P(
        "<b>Script:</b> <font face='Courier'>collect_esp.py</font> — opens serial, sends HELLO / CH 6 / HOLD, writes radiotap PCAP + JSON stats for BSSID 8c:a3:99:f1:01:a1. "
        "<b>How:</b> Stop monitor.py first so the port is free. ESP8266 and ESP32 use the same framing, different max payload.",
        st, "BodyL"))
    story.append(code("""
python3 ~/Arduino/wifi-audit-airtel-alan-8063/collect_esp.py \\
  --port /dev/ttyUSB0 --label ESP8266 --channel 6 --seconds 45 \\
  --out ~/Arduino/wifi-audit-airtel-alan-8063/raw/esp8266_ch6.json

python3 ~/Arduino/wifi-audit-airtel-alan-8063/collect_esp.py \\
  --port /dev/ttyUSB1 --baud 921600 --label ESP32 --channel 6 --seconds 40 \\
  --out ~/Arduino/wifi-audit-airtel-alan-8063/raw/esp32_ch6.json
""", st))
    story.append(P(
        "<b>Flags:</b> --port required; --baud default 921600; --seconds duration; --channel 1-13; --label name in JSON; --out path (also writes .pcap). "
        "<b>What to look for:</b> firmware ESP8266-MON / ESP32-MON, ap_rssi_dbm populated, ssids_in_bss contains Airtel_alan_8063. Then dissect beacons:",
        st, "BodyL"))
    story.append(code("""
tshark -r raw/esp32_ch6.pcap -Y 'wlan.bssid == 8c:a3:99:f1:01:a1 && wlan.fc.type_subtype == 0x0008' -c 1 -V
# or parse IEs in Python (tag 48 = RSN, 221 00:50:f2 type 1 = WPA, type 2 = WMM)
""", st))

    story.append(P("Step 11 — ESP32 active scan (probe requests)", st, "H3c"))
    story.append(P(
        "<b>Why:</b> Active scan makes the AP answer probe responses; the IDF fills wifi_ap_record_t (auth, pair/group cipher, WPS bit, PHY, bandwidth, country). "
        "<b>How:</b> Flash esp32-active-scan (UART 115200). On boot it runs SCAN by itself. You can send SCAN again as a line on serial. "
        "This transmits probes. It does not deauth or associate.",
        st, "BodyL"))
    story.append(code("""
$CLI compile --fqbn esp32:esp32:esp32 ~/Arduino/esp32-active-scan
$CLI upload  -p /dev/ttyUSB1 --fqbn esp32:esp32:esp32 ~/Arduino/esp32-active-scan
# then capture JSON (firmware baud is 115200):
python3 - <<'PY'
import serial, time
from pathlib import Path
ser=serial.Serial('/dev/ttyUSB1', 115200, timeout=0.2)
time.sleep(0.4); ser.reset_input_buffer(); ser.write(b'SCAN\\n')
buf=b''; t0=time.time()
while time.time()-t0<90:
    buf += ser.read(8192)
    if b'active_scan_done' in buf: break
ser.close()
Path('raw/esp32_active_scan.log').write_bytes(buf)
print(buf.decode('utf-8','replace')[-2000:])
PY
""", st))
    story.append(P(
        "<b>Serial commands:</b> SCAN (full + directed + per-channel), TARGET (same in this sketch). "
        "<b>What to look for:</b> auth WPA-WPA2-PSK, pair TKIP_CCMP, group TKIP, wps false, bw 20, phy bgn, country IN, txpwr 16 on the target BSSID.",
        st, "BodyL"))

    story.append(P("Step 12 — LAN device list", st, "H3c"))
    story.append(P(
        "<b>Why:</b> Air sniffing misses sleeping 5 GHz STAs. ARP/ping of 192.168.1.0/24 lists IPv4 neighbors on the same ONU LAN (both bands). "
        "<b>How:</b> nmap -sn ICMP+ARP; -PR forces ARP. Combine with tshark unique MACs from pcaps.",
        st, "BodyL"))
    story.append(code("""
ip neigh show
nmap -sn -T4 192.168.1.0/24
nmap -sn -PR -T4 192.168.1.0/24
tshark -r raw/esp8266_ch6.pcap -Y 'wlan.bssid == 8c:a3:99:f1:01:a1' \\
  -T fields -e wlan.sa -e wlan.ta | sort | uniq -c | sort -nr
""", st))
    story.append(P(
        "<b>What to look for:</b> 192.168.1.1 gateway :a0; 192.168.1.8 Intel b8:f7:75:ac:41:5d; 192.168.1.13/.14 this PC. Privacy MACs (second hex 2,6,A,E) may appear on air only.",
        st, "BodyL"))

    story.append(P("Step 13 — Gateway fingerprint (no login)", st, "H3c"))
    story.append(P(
        "<b>Why:</b> Identify the ONU HTTP stack and whether WAN-style admin is on LAN. Do not guess passwords. "
        "<b>How:</b> curl HTTP then HTTPS; openssl for the certificate; nmap top ports is enough.",
        st, "BodyL"))
    story.append(code("""
curl -sS -m 5 -D - http://192.168.1.1/ | head
curl -sk -m 8 https://192.168.1.1/ -D -
echo | openssl s_client -connect 192.168.1.1:443 -servername 192.168.1.1 2>/dev/null \\
  | openssl x509 -noout -subject -issuer -dates
nmap -Pn -T4 --top-ports 30 192.168.1.1
""", st))
    story.append(P(
        "<b>What to look for:</b> 302 to HTTPS, Server Boa/0.94.13, ports 53/80/443, cert O=My Company Ltd C=CN, login SPA scripts lang_CN_zh.js.",
        st, "BodyL"))

    story.append(P("Step 14 — Capture the WPA2 4-way handshake", st, "H3c"))
    story.append(P(
        "<b>Why:</b> Prove which ciphers/AKM the BSS actually negotiated. "
        "<b>How:</b> Re-flash ESP32-MON if active-scan firmware is still loaded. Sniff ch 6, then bounce <b>only wlan1</b> (this PC's 2.4 GHz NIC). wlan0 stays up so you keep 5 GHz internet. Do not deauth other people.",
        st, "BodyL"))
    story.append(code("""
# 1) ESP32 must run ESP32-MON @ 921600
$CLI upload -p /dev/ttyUSB1 --fqbn esp32:esp32:esp32 ~/Arduino/esp32-wifi-monitor
# 2) Start collect_esp.py (or the handshake snippet) on ttyUSB1, channel 6
# 3) In another terminal, after ~3 seconds:
nmcli device disconnect wlan1
sleep 2
nmcli device connect wlan1
# 4) Stop collector; extract EAPOL:
tshark -r raw/handshake_esp32.pcap -Y eapol -w raw/Airtel_alan_8063_handshake.pcap
tshark -r raw/Airtel_alan_8063_handshake.pcap -V | less
""", st))
    story.append(P(
        "<b>What to look for:</b> Four frames, Message number 1-4. M2 RSN: Group TKIP, Pairwise AES-CCM, AKM PSK, RSN caps 0x0080 (MFPC). "
        "M3 Key Length 16 (CCMP-128), Encrypted Key Data present (GTK). Filter in Wireshark GUI: eapol.",
        st, "BodyL"))

    story.append(P("Step 15 — Build the findings PDF", st, "H3c"))
    story.append(code("""
~/Arduino/wifi-audit-airtel-alan-8063/.venv/bin/python \\
  ~/Arduino/wifi-audit-airtel-alan-8063/generate_report.py
~/Arduino/wifi-audit-airtel-alan-8063/.venv/bin/python \\
  ~/Arduino/wifi-audit-airtel-alan-8063/generate_full_manual.py
""", st))
    story.append(P(
        "The venv only needs reportlab (pip install reportlab inside the venv). Do not use the system Kali pip without a venv.",
        st, "BodyL"))

    story.append(P("5. Scripts — what they do", st, "H1c"))
    story.append(table(
        ["Script", "Role / usage"],
        [
            ["esp8266-wifi-monitor.ino", "Promiscuous callback, ring buffer, UART A5 5A frames. Commands: HOP, HOLD, CH n, HOPMS n, HELLO, STATS."],
            ["flash.sh / run.sh", "Compile+upload ESP8266; start monitor.py. Env: SERIAL_PORT, FQBN, ARDUINO_CLI."],
            ["host/monitor.py", "Decode UART, write radiotap PCAP, TZSP to 127.0.0.1:37008, curses TUI, Wireshark extcap mode (--capture --fifo)."],
            ["esp32-wifi-monitor.ino", "Same UART protocol, 256-byte payload, default lock ch 6. Extra command SCAN dumps a small JSON AP list."],
            ["esp32-active-scan.ino", "STA-only, 115200 JSON. Active probes: full hidden, directed SSID, directed BSSID+ch6, channels 1-13. Commands SCAN / TARGET."],
            ["collect_esp.py", "Non-interactive capture. --port --baud --seconds --channel --label --out. Filters JSON stats to target BSSID."],
            ["generate_report.py", "Findings-only PDF from measured constants."],
            ["generate_full_manual.py", "This hardware + command manual."],
        ],
        [2.1 * inch, 5.4 * inch],
        st,
    ))

    story.append(P("5.1 UART frame format (both sniffer firmwares)", st, "H2c"))
    story.append(code("""
byte:  A5  5A  n_lo n_hi  type  body[0..n-3]  crc8
n    = 1 + len(body) + 1     (type + body + crc)
type = 0x01 packet | 0x02 hello | 0x03 stats
crc8 = Dallas-style poly 0x07 over (type||body)
packet body: rssi:i8, channel:u8, rate:u8, sig_mode:u8, mcs:u8, reserved:u8, orig_len:u16le, frame[]
Host ASCII commands end with newline. Never mix a second serial program on the same tty.
""", st))
    story.append(P(
        "monitor.py rebuilds IEEE80211_RADIOTAP (flags, rate, channel, dBm signal) and writes LINKTYPE 127. "
        "That is what Wireshark needs to decode wlan.* fields.",
        st))

    story.append(P("6. Findings (from this run)", st, "H1c"))
    story.append(table(
        ["ID", "Sev", "Finding"],
        [
            ["F-01", "HIGH", "Both bands still offer WPA1+WPA2-PSK (mixed mode)"],
            ["F-02", "HIGH", "TKIP is group cipher; TKIP also offered pairwise"],
            ["F-03", "MEDIUM", "802.11w / MFP not enabled on the BSS (STA was MFPC, AP did not complete PMF)"],
            ["F-04", "MEDIUM", "Hidden 5 GHz BSS 8e:a3:99:f1:01:a2 is WPA2-CCMP only (better than the main SSID)"],
            ["F-05", "LOW", "Co-channel neighbor Shiyas -2.4 G on ch 6 (40 MHz)"],
            ["F-06", "INFO", "Lab ESP32 factory SoftAP was OPEN (ESP_A22879); replaced by audit firmware"],
            ["F-07", "INFO", "WPS bit false on 2.4 GHz target (active scan)"],
            ["F-08", "LOW", "ONU UI is Boa/0.94.13 + 2018 self-signed generic CN cert"],
            ["F-09", "HIGH", "Handshake: unicast CCMP-128, group TKIP, AKM PSK (not SAE)"],
        ],
        [0.6 * inch, 0.85 * inch, 6.05 * inch],
        st,
        severity_col=1,
    ))

    story.append(P("6.1 Handshake (audit extraction)", st, "H2c"))
    story.append(P(
        "Owner wlan1 reconnect produced EAPOL M1-M4 between AP 8c:a3:99:f1:01:a1 and STA 3c:33:32:cf:be:bc. "
        "Key descriptor v2 (HMAC-SHA1). M2 RSN: group TKIP, pairwise CCMP, AKM PSK, caps 0x0080 (MFPC, not MFPR). "
        "M3 key length 16 = CCMP-128 PTK; 80-byte encrypted key data carries the GTK. M1/M2 replay 1, M3/M4 replay 2. "
        "PSK was not tested. Offline guessing is theoretically possible for WPA2-PSK; WPA3-SAE would not allow it. "
        "File: raw/Airtel_alan_8063_handshake.pcap (4 packets). Wireshark filter: eapol.",
        st))

    story.append(P("6.2 Devices observed on the ESS / LAN", st, "H2c"))
    story.append(table(
        ["Address", "Role"],
        [
            ["192.168.1.1 / 8c:a3:99:f1:01:a0", "Airtel ONU LAN + extra 2.4 GHz VA"],
            ["8c:a3:99:f1:01:a1 / :a2", "2.4 GHz AP / 5 GHz AP (same SSID)"],
            ["8e:a3:99:f1:01:a2", "Hidden 5 GHz BSS (guest/IoT candidate)"],
            ["192.168.1.8 / b8:f7:75:ac:41:5d", "Intel Corporate client (live ARP)"],
            ["192.168.1.14 / d0:39:57:a9:6f:13", "This PC wlan0 (5 GHz)"],
            ["192.168.1.13 / 3c:33:32:cf:be:bc", "This PC wlan1 (2.4 GHz, handshake STA)"],
            ["3e:2a:ba:72:fc:96", "Privacy-MAC STA (air, last 30 s, no ARP)"],
            ["da:e7:44:4c:1a:03", "Privacy-MAC STA (busy earlier; likely phone)"],
            ["a2:3a:07:d8:ff:c5", "Privacy-MAC STA (brief)"],
        ],
        [2.6 * inch, 4.9 * inch],
        st,
    ))

    story.append(P("7. Recommendations", st, "H1c"))
    recs = [
        "On the Airtel/ONU Wi-Fi page: WPA2-AES only or WPA2+WPA3 / WPA3-SAE. Disable WPA and TKIP.",
        "Then enable 802.11w (PMF) Capable, later Required.",
        "Prefer 5 GHz (or Wi-Fi 6 if offered) for phones and PCs; keep 2.4 GHz for IoT.",
        "Review the hidden 5 GHz BSS: isolate guests or disable if unused.",
        "If 2.4 GHz is slow, try ch 1 or 11 (20 MHz) after checking neighbors.",
        "Change ONU admin password if it is still default; leave WAN admin off.",
        "Do not leave ESP32 factory SoftAP enabled next to the home AP.",
        "After switching to CCMP-only/WPA3, rotate the Wi-Fi passphrase.",
    ]
    for i, r in enumerate(recs, 1):
        story.append(P(f"{i}. {r}", st, "BulletBody"))

    story.append(P("8. Limits of this method", st, "H1c"))
    story.append(P(
        "ESP8266 and classic ESP32 are 2.4 GHz only. ESP8266 truncates frames; do not expect a usable handshake there. "
        "ESP32 capture snaplen in firmware was 256 bytes (enough for EAPOL). "
        "nmcli/iw in managed mode do not show other clients' 802.11 headers. "
        "ARP scan misses guest-isolated or fully asleep STAs. The ONU 'connected devices' page is the only complete list. "
        "sudo iw scan was not used (password required). Active scan transmits probes — legal here because the auditor owns the ESS and authorized it.",
        st))

    story.append(P("9. Artifact index", st, "H1c"))
    story.append(table(
        ["File", "Contents"],
        [
            ["raw/esp8266_ch6.pcap / .json", "45 s lock ch 6 ESP8266"],
            ["raw/esp32_ch6.pcap / .json", "40 s lock ch 6 ESP32 (RSN/HT/WMM)"],
            ["raw/esp32_active_scan.json", "Probe-request wifi_ap_record_t dump"],
            ["raw/handshake_esp32.pcap", "Full window including reconnect"],
            ["raw/Airtel_alan_8063_handshake.pcap", "Four EAPOL messages only"],
            ["raw/handshake_analysis.txt", "M1-M4 field notes"],
            ["raw/host_link.txt / nmcli_*.txt", "iw link, station dump, survey"],
            ["Airtel_alan_8063_WiFi_Audit_Report.pdf", "Findings report"],
            ["Airtel_alan_8063_Technical_Audit_Manual.pdf", "This manual"],
        ],
        [3.0 * inch, 4.5 * inch],
        st,
    ))

    story.append(Spacer(1, 0.2 * inch))
    story.append(P(
        f"Generated {datetime.now().strftime('%Y-%m-%d %H:%M %Z')} on the audit host. End of manual.",
        st, "Foot"))

    OUT.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(PDF),
        pagesize=letter,
        leftMargin=0.7 * inch,
        rightMargin=0.7 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.5 * inch,
        title="Technical audit manual — Airtel_alan_8063",
        author="Local wireless assessment",
        subject="Hardware, commands, scripts, and findings",
    )
    doc.build(story, onFirstPage=header_footer, onLaterPages=header_footer)
    print("wrote", PDF, PDF.stat().st_size)


if __name__ == "__main__":
    build()
