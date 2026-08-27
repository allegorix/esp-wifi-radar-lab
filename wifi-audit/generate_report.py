#!/usr/bin/env python3
"""Generate the Airtel_alan_8063 Wi-Fi audit PDF from collected measurements."""

from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    KeepTogether,
    ListFlowable,
    ListItem,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

OUT = Path("/home/control/Arduino/wifi-audit-airtel-alan-8063")
PDF = OUT / "Airtel_alan_8063_WiFi_Audit_Report.pdf"

NAVY = colors.HexColor("#1a2332")
TEAL = colors.HexColor("#1f6f8b")
RED = colors.HexColor("#9b2c2c")
AMBER = colors.HexColor("#b45309")
GREEN = colors.HexColor("#166534")
ROW = colors.HexColor("#eef4f7")
HEAD = colors.HexColor("#d5e8f0")
CRIT = colors.HexColor("#fee2e2")
HIGH = colors.HexColor("#ffedd5")
MED = colors.HexColor("#fef9c3")
LOW = colors.HexColor("#dcfce7")


def styles():
    s = getSampleStyleSheet()
    s.add(ParagraphStyle("CoverTitle", fontName="Times-Bold", fontSize=22, leading=26, textColor=NAVY, alignment=TA_CENTER, spaceAfter=8))
    s.add(ParagraphStyle("CoverSub", fontName="Times-Italic", fontSize=12, leading=16, textColor=TEAL, alignment=TA_CENTER, spaceAfter=6))
    s.add(ParagraphStyle("Meta", fontName="Times-Roman", fontSize=10, leading=14, alignment=TA_CENTER, textColor=NAVY, spaceAfter=3))
    s.add(ParagraphStyle("H1c", fontName="Times-Bold", fontSize=14, leading=18, textColor=NAVY, spaceBefore=12, spaceAfter=6, borderPadding=0))
    s.add(ParagraphStyle("H2c", fontName="Times-Bold", fontSize=12, leading=15, textColor=TEAL, spaceBefore=8, spaceAfter=4))
    s.add(ParagraphStyle("BodyJ", fontName="Times-Roman", fontSize=10, leading=14, alignment=TA_JUSTIFY, spaceAfter=6))
    s.add(ParagraphStyle("BodyL", fontName="Times-Roman", fontSize=10, leading=14, alignment=TA_LEFT, spaceAfter=4))
    s.add(ParagraphStyle("Cell", fontName="Times-Roman", fontSize=8, leading=11, textColor=NAVY))
    s.add(ParagraphStyle("CellB", fontName="Times-Bold", fontSize=8, leading=11, textColor=NAVY))
    s.add(ParagraphStyle("Foot", fontName="Times-Italic", fontSize=8, leading=10, textColor=colors.HexColor("#555555")))
    s.add(ParagraphStyle("Callout", fontName="Times-Roman", fontSize=10, leading=14, backColor=HIGH, borderPadding=6, spaceAfter=8, leftIndent=6, rightIndent=6))
    s.add(ParagraphStyle("BulletBody", fontName="Times-Roman", fontSize=10, leading=13, leftIndent=12, spaceAfter=2))
    return s


def header_footer(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(NAVY)
    canvas.rect(0, letter[1] - 28, letter[0], 28, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Times-Roman", 8)
    canvas.drawString(54, letter[1] - 18, "Wi-Fi security audit  |  SSID Airtel_alan_8063  |  Passive + ESP32 active scan")
    canvas.setFillColor(TEAL)
    canvas.rect(0, 0, letter[0], 32, fill=1, stroke=0)
    canvas.setFillColor(colors.white)
    canvas.setFont("Times-Roman", 8)
    canvas.drawString(54, 14, "Confidential — owner-authorized assessment. No PSK, handshake cracking, or injection.")
    canvas.drawRightString(letter[0] - 54, 14, f"Page {doc.page}")
    canvas.restoreState()


def P(text, st, name="BodyJ"):
    return Paragraph(text, st[name])


def cell(text, st, bold=False):
    t = (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return Paragraph(t, st["CellB"] if bold else st["Cell"])


def table(headers, rows, widths, st, severity_col=None):
    hdr = [cell(h, st, True) for h in headers]
    data = [hdr]
    for r in rows:
        data.append([cell(c, st) for c in r])
    t = Table(data, colWidths=widths, repeatRows=1)
    cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), HEAD),
        ("TEXTCOLOR", (0, 0), (-1, 0), NAVY),
        ("FONTNAME", (0, 0), (-1, 0), "Times-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9bb8c4")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    for i, r in enumerate(rows, start=1):
        if i % 2 == 0:
            cmds.append(("BACKGROUND", (0, i), (-1, i), ROW))
        if severity_col is not None:
            sev = str(r[severity_col]).upper()
            bg = {"CRITICAL": CRIT, "HIGH": HIGH, "MEDIUM": MED, "LOW": LOW, "INFO": ROW}.get(sev)
            if bg:
                cmds.append(("BACKGROUND", (0, i), (-1, i), bg))
    t.setStyle(TableStyle(cmds))
    return t


def build():
    st = styles()
    story = []
    W = 7.5 * inch

    story.append(Spacer(1, 1.3 * inch))
    story.append(P("WIRELESS NETWORK AUDIT REPORT", st, "CoverTitle"))
    story.append(P("SSID: Airtel_alan_8063", st, "CoverSub"))
    story.append(P("Dual-radio 802.11 assessment (passive sniffer + ESP32 active probe scan)", st, "CoverSub"))
    story.append(Spacer(1, 0.25 * inch))
    story.append(P("Classification: Owner-authorized / confidential", st, "Meta"))
    story.append(P("Date: 27 August 2026  &nbsp;|&nbsp;  Location: local LAN (IST)", st, "Meta"))
    story.append(P("Sensors: ESP8266EX (CH340 / ttyUSB0) &nbsp;·&nbsp; ESP32-D0WD-V3 (CP2102 / ttyUSB1) &nbsp;·&nbsp; wlan0 5 GHz &nbsp;·&nbsp; wlan1 2.4 GHz", st, "Meta"))
    story.append(P("Overall security posture: <b>WEAK — mixed WPA/WPA2 with TKIP</b>", st, "Meta"))
    story.append(Spacer(1, 0.4 * inch))
    story.append(P(
        "This assessment used passive observation plus an owner-authorized ESP32 <b>active scan</b> (802.11 probe requests only). "
        "No deauthentication, no association, no PSK recovery, and no handshake brute-force was performed.",
        st, "BodyJ"))

    story.append(P("1. Executive summary", st, "H1c"))
    story.append(P(
        "<b>Airtel_alan_8063</b> is a dual-band concurrent Airtel fiber gateway (OEM OUI Servercom India). "
        "The same SSID is advertised on 2.4 GHz channel 6 (20 MHz, BSSID 8c:a3:99:f1:01:a1) and 5 GHz channel 161 "
        "(80 MHz VHT, BSSID 8c:a3:99:f1:01:a2). Both bands still offer <b>WPA (WPA1) + WPA2-PSK</b> with "
        "<b>TKIP as the group cipher</b> and TKIP+CCMP pairwise ciphers. 802.11w / PMF is disabled. "
        "That combination is the dominant finding: it is compatible with old clients, but it is below current hardening baselines "
        "and keeps TKIP/MIC attacks and mixed-mode downgrade in the threat model.",
        st))
    story.append(P(
        "RF quality at the auditor desk is good on 2.4 GHz (ESP8266 RSSI average −47 dBm on channel 6) and usable on 5 GHz "
        "(wlan0 −64 dBm, VHT MCS 6 / 80 MHz / 2 SS, ~527 Mbit/s receive). A hidden WPA2-CCMP-only BSS on the 5 GHz radio "
        "(locally administered 8e:a3:99:f1:01:a2) is consistent with a guest or IoT SSID. "
        "A co-channel 40 MHz neighbor (<i>Shiyas -2.4 G</i>) shares channel 6 at low RSSI.",
        st))

    story.append(P("Top findings", st, "H2c"))
    story.append(table(
        ["ID", "Sev", "Finding", "Evidence"],
        [
            ["F-01", "HIGH", "WPA1+WPA2 mixed mode still enabled on both bands", "nmcli WPA-FLAGS / RSN-FLAGS; WPA IE 00:50:F2 type 1 in 2.4 GHz beacons"],
            ["F-02", "HIGH", "TKIP group cipher (and TKIP pairwise offered)", "RSN/WPA flags: group_tkip, pair_tkip + pair_ccmp, PSK"],
            ["F-03", "MEDIUM", "802.11w / MFP not negotiated (pmf=0)", "iw station dump MFP: no on wlan0 and wlan1"],
            ["F-04", "MEDIUM", "Hidden extra 5 GHz BSS (likely guest/IoT)", "BSSID 8e:a3:99:f1:01:a2, SSID empty, WPA2-CCMP only"],
            ["F-05", "LOW", "Co-channel 2.4 GHz interferer on ch 6", "SSID Shiyas -2.4 G, 40 MHz, RSSI ~−32 dBm"],
            ["F-06", "INFO", "Lab ESP32 had an OPEN SoftAP (now flashed)", "SSID ESP_A22879 was on ch 1; later replaced by scan/monitor fw"],
            ["F-07", "INFO", "WPS not advertised on 2.4 GHz target", "ESP32 active scan: wps=false on 8c:a3:99:f1:01:a1"],
            ["F-08", "LOW", "Gateway web UI is legacy Boa + self-signed cert", "https://192.168.1.1 Server Boa/0.94.13; cert O=My Company Ltd, C=CN"],
            ["F-09", "HIGH", "WPA2-PSK 4-way handshake uses CCMP unicast + TKIP group", "EAPOL M1-M4; STA RSN group TKIP, pairwise CCMP, AKM PSK"],
        ],
        [0.55*inch, 0.75*inch, 2.7*inch, 3.5*inch],
        st,
        severity_col=1,
    ))

    story.append(P("2. Scope, sensors, and method", st, "H1c"))
    story.append(P(
        "Scope is the BSS set that advertises SSID <b>Airtel_alan_8063</b> plus immediately adjacent 2.4/5 GHz neighbors "
        "visible from the same desk. The audit is a configuration and RF hygiene review, not a penetration test.",
        st))
    story.append(table(
        ["Sensor", "Identity", "Role"],
        [
            ["ESP8266EX", "MAC 48:3f:da:36:57:62, CH340 ttyUSB0, fw ESP8266-MON @ 921600", "Promiscuous 2.4 GHz sniffer. 45 s lock on ch 6 (738 frames) + 42 min hop capture (10 349 BSS frames)."],
            ["ESP32-D0WD-V3 rev3", "STA MAC 1c:c3:ab:a2:28:78, CP2102 ttyUSB1, fw ESP32-MON @ 921600", "Promiscuous 2.4 GHz sniffer. 40 s lock on ch 6 (412 frames, AP RSSI avg −67.7 dBm). Full RSN/HT/WMM IEs."],
            ["Host wlan0", "d0:39:57:a9:6f:13 associated to :a2", "Managed 5 GHz client: ch 161 / 80 MHz, link −64 dBm, IPv4 192.168.1.14."],
            ["Host wlan1", "3c:33:32:cf:be:bc (RTL8192EU) associated to :a1", "Managed 2.4 GHz client: ch 6 / 20 MHz, link −52 dBm, IPv4 192.168.1.13."],
        ],
        [1.3*inch, 2.5*inch, 3.7*inch],
        st,
    ))
    story.append(P(
        "ESP8266 promiscuous mode on this SoC returns truncated 802.11 bodies (management ≈ 112 bytes, data mostly MAC headers). "
        "That is enough for SSID, BSSID, TIM, country, WPA IE, addresses, and frame types. Full RSN/HT/VHT IEs and 5 GHz PHY "
        "come from the host adapters, which were already associated to the target SSID.",
        st, "Foot"))

    story.append(P("3. Target BSS identity", st, "H1c"))
    story.append(table(
        ["Field", "2.4 GHz radio", "5 GHz radio"],
        [
            ["SSID", "Airtel_alan_8063", "Airtel_alan_8063 (same ESS)"],
            ["BSSID", "8c:a3:99:f1:01:a1", "8c:a3:99:f1:01:a2"],
            ["OUI / OEM", "8C:A3:99 Servercom (India) Pvt Ltd", "Same OUI, +1 locally on last octet"],
            ["Channel / width", "6 (2437 MHz), 20 MHz", "161 (5805 MHz), 80 MHz, centre 5775 MHz"],
            ["Advertised rate", "130 Mbit/s (HT 20 MHz)", "1170 Mbit/s (VHT 80 MHz)"],
            ["Beacon interval / DTIM", "100 TU / DTIM 1", "100 TU / DTIM 1"],
            ["Country IE", "IN, ch 1–13, max TX 20 dBm", "UNII-3 ch 161 (not DFS)"],
            ["Host RSSI", "wlan1 −52 dBm (avg −52)", "wlan0 −64 dBm (avg −63; chains −69/−64)"],
            ["ESP8266 RSSI (ch 6 lock)", "min −63 / avg −47.3 / max −38 dBm (n=626)", "n/a (2.4 GHz only)"],
            ["Security advertised", "WPA1 + WPA2, PSK, TKIP+CCMP / group TKIP", "WPA1 + WPA2, PSK, TKIP+CCMP / group TKIP"],
            ["PMF / 802.11w", "Not used (MFP: no)", "Not used (MFP: no)"],
            ["WMM", "Yes", "Yes"],
        ],
        [1.7*inch, 2.9*inch, 2.9*inch],
        st,
    ))
    story.append(P(
        "Capability Information on 2.4 GHz beacons is 0x1411: ESS, Privacy, Short Slot Time, Radio Measurement. "
        "Supported rates include the full 802.11b/g set (1–54 Mbit/s). TIM DTIM period is 1 (latency-friendly, slightly higher STA power use). "
        "Microsoft WPA IE (OUI 00:50:F2 type 1) is present, confirming WPA1 is still announced — not only WPA2/RSN.",
        st))

    story.append(P("Related BSSIDs on the same AP", st, "H2c"))
    story.append(table(
        ["BSSID", "SSID", "Band", "Notes"],
        [
            ["8c:a3:99:f1:01:a0", "(no SSID in truncated data frames)", "2.4 GHz", "Same OUI, last octet :a0. Seen as TA in Data/QoS toward the BSS (1 050 frames / 42 min). Typical extra virtual AP / WDS / backhaul VA."],
            ["8c:a3:99:f1:01:a1", "Airtel_alan_8063", "2.4 GHz ch 6", "Primary 2.4 GHz BSS."],
            ["8c:a3:99:f1:01:a2", "Airtel_alan_8063", "5 GHz ch 161", "Primary 5 GHz BSS (band steering)."],
            ["8e:a3:99:f1:01:a2", "<hidden>", "5 GHz ch 161", "U/L bit set (locally administered). WPA2-CCMP only, no WPA1. Strong candidate for guest / IoT SSID."],
        ],
        [1.6*inch, 1.6*inch, 1.3*inch, 3.0*inch],
        st,
    ))

    story.append(P("4. Security analysis", st, "H1c"))
    story.append(P("4.1 Encryption and AKM", st, "H2c"))
    story.append(P(
        "ESP32 air capture of the 2.4 GHz beacon (256-byte body) contains both a Microsoft WPA IE and an RSN IE: "
        "AKM <b>PSK</b>, pairwise <b>TKIP + CCMP</b>, group <b>TKIP</b>, RSN capabilities <b>0x0000</b> "
        "(MFP capable = 0, MFP required = 0). Host nmcli shows the same suite on the 5 GHz copy. "
        "HT Capabilities / HT Information (primary channel 6) and WMM (00:50:F2 type 2) are present. No WPS IE in the captured tags. "
        "Modern stations will prefer CCMP, but the AP still:",
        st))
    story.append(P("• Allows a WPA/TKIP-only client to join.", st, "BulletBody"))
    story.append(P("• Uses TKIP to protect broadcast/multicast (group cipher), even when unicast is AES.", st, "BulletBody"))
    story.append(P("• Cannot enable PMF required, because TKIP and WPA1 are incompatible with 802.11w.", st, "BulletBody"))
    story.append(P(
        "TKIP has been deprecated by the Wi-Fi Alliance for years (MIC attacks, key mixing weaknesses, and incompatibility with WPA3/PMF). "
        "Leaving it on is the default of many ISP gateways “for compatibility”. For a home LAN in 2026 it is no longer justified unless a specific "
        "legacy STA cannot do AES — in which case that STA should be isolated on a separate SSID, not allowed to weaken the main ESS.",
        st))

    story.append(P("4.2 Protected Management Frames", st, "H2c"))
    story.append(P(
        "iw station dump reports <b>MFP: no</b> on both associated auditor interfaces. NetworkManager pmf=0. "
        "The Linux STA's RSN IE in EAPOL M2 sets <b>MFPC=1, MFPR=0</b> (capable, not required), but the AP still completed a "
        "descriptor-version-2 (HMAC-SHA1) handshake rather than 802.11w/SHA256. Mixed WPA1/TKIP on the AP is incompatible with PMF required. "
        "Management frames therefore stay unauthenticated on this BSS.",
        st))

    story.append(P("4.3 Hidden 5 GHz BSS", st, "H2c"))
    story.append(P(
        "8e:a3:99:f1:01:a2 on the same 5 GHz channel as the main SSID advertises an empty SSID and <b>WPA2-CCMP only</b> (no WPA1, no TKIP). "
        "That is a strictly better crypto profile than the main SSID. If this is the guest network, keep it isolated from LAN/WAN as intended "
        "and prefer this profile for the primary SSID as well. Hiding the SSID is not a security control (probes and associations still expose it).",
        st))

    story.append(P("4.4 WPA2 4-way handshake (owner STA reconnect)", st, "H2c"))
    story.append(P(
        "The auditor reassociated this PC's 2.4 GHz radio (wlan1, 3c:33:32:cf:be:bc) while an ESP32 sniffed channel 6. "
        "No other stations were deauthenticated. All four EAPOL-Key messages were captured in 1.4 ms and saved as "
        "raw/Airtel_alan_8063_handshake.pcap. The PSK was not recovered and no offline attack was run.",
        st))
    story.append(table(
        ["Msg", "Dir", "Key info", "What it shows"],
        [
            ["M1", "AP -> STA", "0x008a", "Pairwise, ACK, ANonce; MIC empty (normal); replay=1"],
            ["M2", "STA -> AP", "0x010a", "SNonce + MIC; STA RSN: group TKIP, pairwise CCMP, AKM PSK, caps 0x0080 (MFPC)"],
            ["M3", "AP -> STA", "0x13ca", "Install+ACK+MIC+Secure+encrypted KD; PTK length 16 (CCMP-128); GTK wrapped (80 B); replay=2"],
            ["M4", "STA -> AP", "0x030a", "MIC+Secure; nonce zeroed (normal); handshake complete"],
        ],
        [0.55*inch, 0.9*inch, 0.75*inch, 5.3*inch],
        st,
    ))
    story.append(P(
        "Key Descriptor Version is <b>2 (AES key wrap, HMAC-SHA1 MIC)</b>, not v3 AES-CMAC. AKM is <b>00:0f:ac:02 PSK</b> "
        "(not SAE, not PSK-SHA256, not 802.1X). Pairwise key length 16 bytes confirms <b>CCMP-128</b> for unicast to this STA, "
        "while the STA still names <b>TKIP as the group cipher</b> — so broadcast/multicast stay on TKIP. "
        "Because AKM is WPA2-PSK, a captured handshake is in principle subject to offline PSK guessing; WPA3-SAE would not be. "
        "PSK entropy was not evaluated.",
        st))

    story.append(P("4.5 What was not tested (by design)", st, "H2c"))
    story.append(P(
        "PSK entropy, WPS PIN, WAN/admin authentication, DNS hijack, and client isolation were not tested. "
        "Credentials were not read from the system keyring. No offline handshake attack was performed.",
        st))

    story.append(P("5. Air traffic and associated stations (2.4 GHz)", st, "H1c"))
    story.append(P(
        "ESP8266 hop-mode capture of BSSID 8c:a3:99:f1:01:a1 over ~42 minutes: <b>10 349 frames</b>, RSSI −95 to −37 dBm (mean −66.1, biased by off-channel hop). "
        "Locked channel-6 window (45 s): 738 decoded frames, AP RSSI −47.3 dBm mean — the AP is close and loud at the desk.",
        st))
    story.append(table(
        ["Type subtype", "Name", "Count (42 min)", "Meaning"],
        [
            ["0x0008", "Beacon", "5 790", "AP present, 100 TU interval"],
            ["0x0024", "Null", "3 134", "Power-save / keep-alive from STAs"],
            ["0x0028", "QoS Data", "817", "User traffic (headers only on ESP8266)"],
            ["0x0020", "Data", "443", "Non-QoS data"],
            ["0x0005", "Probe Response", "126", "AP answering scans"],
            ["0x0004", "Probe Request", "23", "STA looking for the ESS"],
            ["0x002c", "QoS Null", "11", "QoS power-save"],
            ["0x000d", "Action", "5", "Spectrum / RM / other mgmt"],
        ],
        [1.1*inch, 1.3*inch, 1.4*inch, 3.7*inch],
        st,
    ))
    story.append(P("Transmitter addresses observed in that BSS", st, "H2c"))
    story.append(table(
        ["TA (MAC)", "Frames", "Classification"],
        [
            ["8c:a3:99:f1:01:a1", "5 921", "Target AP 2.4 GHz BSSID (beacons, probe resp, data from AP)"],
            ["da:e7:44:4c:1a:03", "3 201", "Client STA, locally administered (privacy MAC). Dominant non-AP talker. Phone/laptop class."],
            ["8c:a3:99:f1:01:a0", "1 050", "AP virtual interface on same OEM block"],
            ["3c:33:32:cf:be:bc", "73", "This host's RTL8192EU (wlan1), auditor station"],
            ["b8:f7:75:ac:41:5d", "71", "Additional client STA (globally administered OUI)"],
            ["d0:39:57:a9:6f:13", "18", "This host's wlan0 (primarily on 5 GHz; occasional 2.4 GHz frames)"],
            ["a2:3a:07:d8:ff:c5", "15", "Client STA, locally administered (privacy MAC)"],
        ],
        [1.8*inch, 0.8*inch, 4.9*inch],
        st,
    ))
    story.append(P(
        "During the 45-second channel-6 lock, only the auditor USB WLAN was actively exchanging QoS data besides AP beacons — "
        "other STAs were idle or on 5 GHz. The 42-minute hop set is the better inventory of who actually uses the 2.4 GHz BSS.",
        st, "Foot"))

    story.append(P("6. RF environment and interference", st, "H1c"))
    story.append(table(
        ["SSID / BSSID", "Ch", "Width", "Signal", "Security", "Relation"],
        [
            ["Airtel_alan_8063 / :a1", "6", "20 MHz", "84 / −47 dBm ESP", "WPA1 WPA2 TKIP", "Target 2.4 GHz"],
            ["Airtel_alan_8063 / :a2", "161", "80 MHz", "70–75", "WPA1 WPA2 TKIP", "Target 5 GHz"],
            ["<hidden> / 8e:a3:99:f1:01:a2", "161", "80 MHz", "74", "WPA2 CCMP", "Same AP, better crypto"],
            ["Shiyas -2.4 G / 90:67:17:e8:21:e1", "6", "40 MHz", "29–32", "WPA2 CCMP", "Co-channel interferer"],
            ["W-47VC909 / 08:a6:f7:30:43:49", "11", "40 MHz", "37–47", "WPA1 WPA2 TKIP", "Adjacent 2.4 GHz neighbor"],
            ["ESP_A22879 / 1c:c3:ab:a2:28:79", "1", "40 MHz", "100", "OPEN", "Auditor ESP32 factory SoftAP"],
        ],
        [2.2*inch, 0.55*inch, 0.7*inch, 1.15*inch, 1.3*inch, 1.6*inch],
        st,
    ))
    story.append(P(
        "Channel 6 is the busiest 2.4 GHz choice here. The target uses a 20 MHz primary, which is correct in a crowded band, but "
        "<i>Shiyas -2.4 G</i> occupies 40 MHz centred on 6 and will raise the noise floor when that neighbor is active. "
        "If 2.4 GHz performance matters, try AP channel 1 (watch the lab ESP32 on 1) or 11 (overlaps W-47VC909). "
        "5 GHz ch 161 / 80 MHz is clean in this scan set and is the correct default for laptops and phones. "
        "wlan1 reporting 1 Mbit/s RX bitrate while TX is MCS 7 is an RTL8192EU driver/USB artifact, not an AP defect — "
        "wlan0 on 5 GHz is healthy at 527 Mbit/s RX.",
        st))

    story.append(P("7. LAN attachment (auditor stations only)", st, "H1c"))
    story.append(table(
        ["Interface", "IPv4", "Gateway / DNS", "IPv6"],
        [
            ["wlan0 (5 GHz)", "192.168.1.14/24", "192.168.1.1", "2401:4900:8fdd:b988::/64 (provider SLAAC) + fe80::/64"],
            ["wlan1 (2.4 GHz)", "192.168.1.13/24", "192.168.1.1", "not recorded"],
        ],
        [1.6*inch, 1.5*inch, 1.5*inch, 2.9*inch],
        st,
    ))
    story.append(P(
        "The LAN is a single 192.168.1.0/24 with the gateway providing DNS. Prefix 2401:4900 is the operator's IPv6. "
        "LAN-side fingerprint of 192.168.1.1 (no login attempted): ICMP 1.5 ms; TCP <b>53, 80, 443</b> open; HTTP/1.0 302 to HTTPS. "
        "Banner <b>Server: Boa/0.94.13</b> (legacy embedded httpd). Ethernet/LAN MAC <b>8c:a3:99:f1:01:a0</b> matches the extra 2.4 GHz transmitter seen on the air. "
        "TLS is a self-signed cert (C=CN, ST=JS, O=My Company Ltd, CN=192.168.1.1, notBefore 2018-12-06). "
        "The login page is an Airtel-style ONT SPA (Backbone LOGIN_PAGE, lang_CN_zh.js, red #E40000 buttons). "
        "Admin credentials were not tried. Change the ONT password if it is still the ISP default, and keep WAN/remote admin off.",
        st))

    story.append(P("8. ESP32 sensor notes", st, "H1c"))
    story.append(P(
        "The attached ESP32 is an ESP32-D0WD-V3 (revision 3.1), dual-core 240 MHz, Wi-Fi + BT, 4 MB flash, crystal 40 MHz, "
        "STA MAC <b>1c:c3:ab:a2:28:78</b>. Factory firmware advertised an open SoftAP <b>ESP_A22879</b> (BSSID :28:79, ch 1). "
        "That open AP was replaced. Promiscuous lock on channel 6 (40 s) decoded <b>412</b> frames at RSSI −77 to −65 dBm "
        "(mean −67.7). The onboard antenna is weaker than the ESP8266 (−47 dBm mean) but the longer payload exposed RSN/HT/WMM.",
        st))

    story.append(P("8.1 ESP32 active scan (probe requests)", st, "H2c"))
    story.append(P(
        "With owner permission, the ESP32 transmitted probe requests: a full 1–13 active scan with hidden SSIDs shown, "
        "a directed probe for SSID Airtel_alan_8063, a BSSID-directed probe on channel 6, and per-channel dwells. "
        "The driver returned wifi_ap_record_t from probe responses. Runtime 6.6 s.",
        st))
    story.append(table(
        ["SSID", "BSSID", "Ch/BW", "Auth / ciphers", "PHY", "WPS", "RSSI"],
        [
            ["Airtel_alan_8063", "8c:a3:99:f1:01:a1", "6 / 20", "WPA-WPA2-PSK / TKIP_CCMP / group TKIP", "11b/g/n", "no", "-67..-69"],
            ["W-47VC909", "08:a6:f7:30:43:49", "11 / 40", "WPA-WPA2-PSK / TKIP_CCMP / group TKIP", "11b/g/n", "no", "-89..-90"],
        ],
        [1.4*inch, 1.45*inch, 0.7*inch, 2.05*inch, 0.7*inch, 0.45*inch, 0.75*inch],
        st,
    ))
    story.append(P(
        "Directed SSID and directed BSSID+ch6 probes both returned exactly one BSS: the 2.4 GHz Airtel_alan_8063. "
        "Country IN, channels 1–13, AP max TX 16 dBm, no secondary channel. "
        "<b>WPS is not advertised</b> (wps=false). No WPA3-SAE, OWE, or enterprise AKM. "
        "PHY is 802.11n, not 11ax. Neighbor Shiyas -2.4 G did not answer probes in this pass. "
        "ESP32 is 2.4 GHz only, so 5 GHz BSS :a2 is absent from this scan.",
        st))

    story.append(P("9. Recommendations (priority order)", st, "H1c"))
    recs = [
        "<b>Disable WPA/TKIP on Airtel_alan_8063.</b> In the Airtel/gateway Wi-Fi page, set security to WPA2-PSK (AES/CCMP only) or, better, WPA3-SAE / WPA2+WPA3 transition. If an old STA fails, move it to a dedicated IoT SSID instead of weakening the main ESS.",
        "<b>Turn on Protected Management Frames.</b> After TKIP is gone, set 802.11w to Capable, then Required once all STAs associate. This is the practical fix for unauthenticated deauth.",
        "<b>Prefer 5 GHz (or Wi-Fi 6 if the ONU offers it) for phones and PCs.</b> The 5 GHz BSS already delivers ~0.5 Gbit/s at the desk. Keep 2.4 GHz for IoT only.",
        "<b>Review the hidden 5 GHz BSS.</b> If it is guest, enable client isolation and a unique PSK. If unused, disable it.",
        "<b>Change channel 6 if 2.4 GHz feels slow</b> after watching whether Shiyas -2.4 G stays on 6. 20 MHz width should remain.",
        "<b>Harden the gateway:</b> unique admin password, current firmware, WPS off, remote/WAN admin off, UPnP off if not required.",
        "<b>Lab ESP32:</b> factory SoftAP ESP_A22879 was open; ESP32-MON is now flashed and the open AP is gone. Do not re-flash stock AT/demo firmware while sitting next to the home AP.",
        "<b>PSK hygiene:</b> after switching to CCMP-only/WPA3, rotate the passphrase. This report did not evaluate passphrase strength.",
    ]
    for i, r in enumerate(recs, 1):
        story.append(P(f"{i}. {r}", st, "BulletBody"))

    story.append(P("10. Residual risk", st, "H1c"))
    story.append(P(
        "After F-01 and F-02 are fixed, residual risk is a normal home-gateway residual: physical RF proximity, client malware, "
        "weak PSK if not rotated, and ISP ONU firmware quality. 5 GHz operation is already in good shape. "
        "2.4 GHz will remain a shared, interference-limited medium regardless of crypto.",
        st))

    story.append(P("Appendix A — Measurement artifacts", st, "H1c"))
    story.append(table(
        ["Artifact", "Path / note"],
        [
            ["ESP8266 ch6 lock JSON/PCAP", "wifi-audit-airtel-alan-8063/raw/esp8266_ch6.json, esp8266_ch6.pcap"],
            ["Long hop capture", "Arduino/esp8266-wifi-monitor/captures/esp8266-20260827-112001.pcap (~40 k frames)"],
            ["Host link / station dump", "raw/host_link.txt"],
            ["nmcli neighbor + security", "raw/nmcli_wifi.txt, raw/nmcli_security.txt (PSK redacted)"],
            ["ESP32 identity", "esptool: ESP32-D0WD-V3 rev 3.1, MAC 1c:c3:ab:a2:28:78, 4 MB flash"],
            ["ESP32 ch6 lock JSON/PCAP", "raw/esp32_ch6.json, raw/esp32_ch6.pcap (412 frames, RSN/HT/WMM IEs)"],
            ["ESP32 active scan", "raw/esp32_active_scan.json — probe requests, wifi_ap_record_t"],
            ["Gateway fingerprint", "192.168.1.1 HTTPS login SPA, Boa/0.94.13, self-signed cert (no auth tried)"],
            ["WPA2 handshake", "raw/Airtel_alan_8063_handshake.pcap (EAPOL M1-M4, owner wlan1 reconnect)"],
        ],
        [2.3*inch, 5.2*inch],
        st,
    ))
    story.append(P("Appendix B — Limits of ESP8266 promiscuous mode", st, "H2c"))
    story.append(P(
        "The ESP8266 does not pass full 802.11 bodies (management ≈ 112 bytes). RSN/HT/WMM were cut after the WPA IE on that radio. "
        "ESP32 promiscuous frames in this sitting are 256 bytes captured / ~326 original and include RSN, HT Capabilities, HT Information, ERP, RM, and WMM. "
        "Host nmcli remains the source for 5 GHz VHT width and the hidden BSS.",
        st))

    story.append(Spacer(1, 0.3 * inch))
    story.append(P(
        f"Report generated {datetime.now().strftime('%Y-%m-%d %H:%M %Z')} from live measurements on this host. "
        "End of report.",
        st, "Foot"))

    OUT.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(PDF),
        pagesize=letter,
        leftMargin=0.75 * inch,
        rightMargin=0.75 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.55 * inch,
        title="Wi-Fi audit — Airtel_alan_8063",
        author="Local wireless assessment",
        subject="Passive 802.11 audit of SSID Airtel_alan_8063",
    )
    doc.build(story, onFirstPage=header_footer, onLaterPages=header_footer)
    print("wrote", PDF, "bytes", PDF.stat().st_size)


if __name__ == "__main__":
    build()
