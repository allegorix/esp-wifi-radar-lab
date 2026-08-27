#!/usr/bin/env python3
"""Dual ESP8266 + ESP32 serial bridge for the 3D Wi-Fi radar."""

from __future__ import annotations

import json
import os
import queue
import sys
import threading
import time

from pathlib import Path

from flask import Flask, Response, jsonify, send_from_directory

sys.path.insert(0, str(Path.home() / "Arduino/esp8266-wifi-monitor/host"))
from monitor import Decoder, TYPE_HELLO, TYPE_PACKET, classify_frame  # noqa: E402

try:
    import serial
except ImportError:
    print("pip3 install pyserial", file=sys.stderr)
    sys.exit(1)

ROOT = Path(__file__).resolve().parent
app = Flask(__name__, static_folder=str(ROOT / "static"))

ESP8266_PORT = os.environ.get("ESP8266_PORT", "/dev/ttyUSB0")
ESP32_PORT = os.environ.get("ESP32_PORT", "/dev/ttyUSB1")
BAUD = int(os.environ.get("SERIAL_BAUD", "921600"))
HTTP_HOST = os.environ.get("HTTP_HOST", "0.0.0.0")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8766"))

_lock = threading.Lock()
_nodes: dict[str, dict] = {}
_sensors = {
    "esp8266": {"ok": False, "pps": 0, "fw": "", "channel": 0, "seen": 0},
    "esp32": {"ok": False, "pps": 0, "fw": "", "channel": 0, "seen": 0},
}
_pps_win: dict[str, list[float]] = {"esp8266": [], "esp32": []}
_clients: list[queue.Queue] = []
_serials: dict[str, object] = {}
_last_wave: dict[str, float] = {}


def _broadcast(event: str, payload: dict) -> None:
    line = f"event: {event}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n"
    dead = []
    for q in list(_clients):
        try:
            q.put_nowait(line)
        except queue.Full:
            dead.append(q)
    for q in dead:
        try:
            _clients.remove(q)
        except ValueError:
            pass


def _rssi_update(node: dict, src: str, rssi: int) -> None:
    key = "rssi_8266" if src == "esp8266" else "rssi_32"
    node[key] = rssi
    samples = node.setdefault("rssi_hist", [])
    samples.append(rssi)
    if len(samples) > 24:
        del samples[0]
    node["rssi"] = int(sum(samples) / len(samples))


def _handle_packet(src: str, body: bytes) -> None:
    if len(body) < 8:
        return
    rssi = int.from_bytes(body[0:1], "little", signed=True)
    ch = int(body[1]) or 1
    frame = bytes(body[8:])
    name, ta, ra, ssid = classify_frame(frame)
    mac = ta if ta and ta != "?" else ra
    if not mac or mac == "?":
        return
    now = time.time()
    with _lock:
        node = _nodes.get(mac)
        if node is None:
            node = {
                "mac": mac,
                "ssid": ssid or "",
                "kind": name,
                "channel": ch,
                "rssi": rssi,
                "rssi_8266": None,
                "rssi_32": None,
                "beacons": 0,
                "data": 0,
                "other": 0,
                "first": now,
                "last": now,
            }
            _nodes[mac] = node
        if ssid:
            node["ssid"] = ssid
        node["kind"] = name
        node["channel"] = ch
        node["last"] = now
        if name == "Beacon":
            node["beacons"] += 1
        elif "Data" in name or name == "Null":
            node["data"] += 1
        else:
            node["other"] += 1
        _rssi_update(node, src, rssi)
        win = _pps_win[src]
        win.append(now)
        cutoff = now - 1.0
        while win and win[0] < cutoff:
            win.pop(0)
        _sensors[src]["pps"] = len(win)
        _sensors[src]["channel"] = ch
        _sensors[src]["seen"] += 1
        _sensors[src]["ok"] = True

    if name in ("Beacon", "ProbeReq", "ProbeResp", "QoS Data", "Data", "Auth"):
        gap = 0.22 if name == "Beacon" else 0.09
        wk = f"{src}:{mac}:{name}"
        prev = _last_wave.get(wk, 0.0)
        if now - prev >= gap:
            _last_wave[wk] = now
            _broadcast(
                "wave",
                {
                    "mac": mac,
                    "ssid": ssid or "",
                    "type": name,
                    "rssi": rssi,
                    "ch": ch,
                    "src": src,
                    "t": now,
                },
            )


def _reader(src: str, port: str) -> None:
    while True:
        try:
            ser = serial.Serial(port, BAUD, timeout=0.05, write_timeout=0.2)
        except Exception as exc:
            with _lock:
                _sensors[src]["ok"] = False
                _sensors[src]["fw"] = str(exc)[:80]
            time.sleep(1.5)
            continue
        with _lock:
            _serials[src] = ser
            _sensors[src]["ok"] = True
        try:
            time.sleep(0.25)
            ser.reset_input_buffer()
            ser.write(b"HELLO\nHOP\n")
            dec = Decoder()
            while True:
                chunk = ser.read(4096)
                if not chunk:
                    continue
                for typ, body in dec.feed(chunk):
                    if typ == TYPE_PACKET:
                        _handle_packet(src, body)
                    elif typ == TYPE_HELLO and len(body) >= 5:
                        fw = body[5:24].split(b"\x00", 1)[0].decode("ascii", "replace")
                        with _lock:
                            _sensors[src]["fw"] = fw
                            _sensors[src]["channel"] = body[3]
                            _sensors[src]["ok"] = True
        except Exception:
            with _lock:
                _sensors[src]["ok"] = False
                _serials.pop(src, None)
            try:
                ser.close()
            except Exception:
                pass
            time.sleep(1.0)


def _janitor() -> None:
    while True:
        time.sleep(0.15)
        now = time.time()
        with _lock:
            stale = [k for k, n in _nodes.items() if now - n["last"] > 25]
            for k in stale:
                del _nodes[k]
            snap = {
                "t": now,
                "sensors": json.loads(json.dumps(_sensors)),
                "nodes": list(_nodes.values()),
            }
        _broadcast("state", snap)


def send_cmd(line: str, which: str = "both") -> None:
    targets = ["esp8266", "esp32"] if which == "both" else [which]
    payload = (line.strip() + "\n").encode("ascii")
    with _lock:
        for src in targets:
            ser = _serials.get(src)
            if ser is None:
                continue
            try:
                ser.write(payload)
            except Exception:
                pass


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/api/state")
def api_state():
    with _lock:
        return jsonify({"sensors": _sensors, "nodes": list(_nodes.values())})


@app.route("/api/cmd", methods=["POST"])
def api_cmd():
    from flask import request

    data = request.get_json(force=True, silent=True) or {}
    cmd = str(data.get("cmd", "")).strip()
    which = str(data.get("which", "both"))
    if not cmd:
        return jsonify({"ok": False}), 400
    send_cmd(cmd, which)
    return jsonify({"ok": True, "cmd": cmd})


@app.route("/events")
def events():
    q: queue.Queue = queue.Queue(maxsize=256)
    _clients.append(q)

    def gen():
        try:
            yield "event: hello\ndata: {\"ok\":true}\n\n"
            while True:
                try:
                    item = q.get(timeout=12)
                    yield item
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            try:
                _clients.remove(q)
            except ValueError:
                pass

    return Response(gen(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def main() -> None:
    threading.Thread(target=_reader, args=("esp8266", ESP8266_PORT), daemon=True).start()
    threading.Thread(target=_reader, args=("esp32", ESP32_PORT), daemon=True).start()
    threading.Thread(target=_janitor, daemon=True).start()
    print(f"Wi-Fi 3D radar  http://127.0.0.1:{HTTP_PORT}")
    print(f"  ESP8266 {ESP8266_PORT} @ {BAUD}")
    print(f"  ESP32   {ESP32_PORT} @ {BAUD}")
    app.run(host=HTTP_HOST, port=HTTP_PORT, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
