#!/usr/bin/env python3
"""Passive 802.11 collector for one serial sniffer (ESP8266 or ESP32)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

import serial

sys.path.insert(0, "/home/control/Arduino/esp8266-wifi-monitor/host")
from monitor import (  # noqa: E402
    TYPE_HELLO,
    TYPE_PACKET,
    TYPE_STATS,
    Decoder,
    classify_frame,
    pcap_global_header,
    pcap_record,
    build_radiotap,
)

TARGET_BSSID = "8c:a3:99:f1:01:a1"
TARGET_SSID = "Airtel_alan_8063"


def mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def in_bss(frame: bytes, bssid: str) -> bool:
    if len(frame) < 16:
        return False
    addrs = [
        mac_str(frame[4:10]),
        mac_str(frame[10:16]),
    ]
    if len(frame) >= 22:
        addrs.append(mac_str(frame[16:22]))
    return bssid.lower() in addrs


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--port", required=True)
    p.add_argument("--baud", type=int, default=921600)
    p.add_argument("--seconds", type=float, default=40)
    p.add_argument("--channel", type=int, default=6)
    p.add_argument("--label", default="esp")
    p.add_argument("--out", required=True)
    args = p.parse_args()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    pcap_path = out.with_suffix(".pcap")

    ser = serial.Serial(args.port, args.baud, timeout=0.05)
    time.sleep(0.3)
    ser.reset_input_buffer()
    ser.write(b"HELLO\n")
    ser.write(f"CH {args.channel}\n".encode())
    ser.write(b"HOLD\n")

    dec = Decoder()
    by_type = Counter()
    rssi_ap = []
    clients = defaultdict(lambda: {"frames": 0, "rssi": [], "types": Counter()})
    ssids = Counter()
    hello_fw = None
    decoded = 0
    t0 = time.time()
    deadline = t0 + args.seconds

    with pcap_path.open("wb") as pf:
        pf.write(pcap_global_header())
        while time.time() < deadline:
            chunk = ser.read(4096)
            if not chunk:
                continue
            for typ, body in dec.feed(chunk):
                if typ == TYPE_HELLO:
                    hello_fw = body[5:24].split(b"\x00", 1)[0].decode("ascii", "replace")
                elif typ == TYPE_PACKET and len(body) >= 8:
                    rssi = int.from_bytes(body[0:1], "little", signed=True)
                    ch = body[1]
                    rate = body[2]
                    sig_mode = body[3]
                    orig = body[6] | (body[7] << 8)
                    frame = bytes(body[8:])
                    now = time.time()
                    rec = pcap_record(
                        now,
                        build_radiotap(rssi, ch, rate, sig_mode) + frame,
                        orig + 16,
                    )
                    pf.write(rec)
                    decoded += 1
                    if not in_bss(frame, TARGET_BSSID):
                        continue
                    name, ta, ra, ssid = classify_frame(frame)
                    by_type[name] += 1
                    if ssid:
                        ssids[ssid] += 1
                    if ta == TARGET_BSSID:
                        rssi_ap.append(rssi)
                    elif ta and ta != "?":
                        clients[ta]["frames"] += 1
                        clients[ta]["rssi"].append(rssi)
                        clients[ta]["types"][name] += 1

    ser.close()

    def stats(vals):
        if not vals:
            return {}
        return {
            "n": len(vals),
            "min": min(vals),
            "max": max(vals),
            "avg": round(sum(vals) / len(vals), 1),
        }

    summary = {
        "label": args.label,
        "port": args.port,
        "channel": args.channel,
        "seconds": round(time.time() - t0, 2),
        "firmware": hello_fw,
        "decoded_frames": decoded,
        "target_bssid": TARGET_BSSID,
        "target_ssid": TARGET_SSID,
        "ap_rssi_dbm": stats(rssi_ap),
        "frame_types": dict(by_type),
        "ssids_in_bss": dict(ssids),
        "stations": {
            mac: {
                "frames": v["frames"],
                "rssi": stats(v["rssi"]),
                "types": dict(v["types"]),
            }
            for mac, v in sorted(clients.items(), key=lambda kv: -kv[1]["frames"])
        },
        "pcap": str(pcap_path),
    }
    out.write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
