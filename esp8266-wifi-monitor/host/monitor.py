#!/usr/bin/env python3
"""ESP8266 serial sniffer -> Wireshark (TZSP + radiotap PCAP)."""

from __future__ import annotations

import argparse
import curses
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter, deque
from datetime import datetime
from pathlib import Path

try:
    import serial
    from serial.tools import list_ports
except ImportError:
    print("pyserial is required: pip3 install pyserial", file=sys.stderr)
    sys.exit(1)

MAGIC = b"\xA5\x5A"
TYPE_PACKET = 0x01
TYPE_HELLO = 0x02
TYPE_STATS = 0x03
LINKTYPE_IEEE802_11_RADIOTAP = 127
TZSP_PORT = 37008
MAX_FRAME = 512

LEGACY_RATE_500KBPS = [2, 4, 11, 22, 12, 18, 24, 36, 48, 72, 96, 108]

MGMT_SUBTYPES = {
    0: "AssocReq",
    1: "AssocResp",
    2: "ReassocReq",
    3: "ReassocResp",
    4: "ProbeReq",
    5: "ProbeResp",
    8: "Beacon",
    9: "ATIM",
    10: "Disassoc",
    11: "Auth",
    12: "Deauth",
    13: "Action",
}
CTRL_SUBTYPES = {
    8: "BlockAckReq",
    9: "BlockAck",
    10: "PS-Poll",
    11: "RTS",
    12: "CTS",
    13: "ACK",
    14: "CF-End",
}
DATA_SUBTYPES = {
    0: "Data",
    4: "Null",
    8: "QoS Data",
    12: "QoS Null",
}


def crc8(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if crc & 0x80 else (crc << 1) & 0xFF
    return crc


def default_port() -> str:
    for p in list_ports.comports():
        hwid = p.hwid or ""
        desc = p.description or ""
        if "1A86" in hwid or "CH340" in desc or "CP210" in desc or "USB2.0-Ser" in desc:
            return p.device
        if p.device.startswith("/dev/ttyUSB") or p.device.startswith("/dev/ttyACM"):
            return p.device
    return "/dev/ttyUSB0"


def mac_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def chan_freq(ch: int) -> int:
    if ch == 14:
        return 2484
    if 1 <= ch <= 13:
        return 2407 + 5 * ch
    return 2412


def build_radiotap(rssi: int, channel: int, rate_idx: int, sig_mode: int) -> bytes:
    present = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5)
    flags = 0
    if sig_mode:
        rate = 0
    elif rate_idx < len(LEGACY_RATE_500KBPS):
        rate = LEGACY_RATE_500KBPS[rate_idx]
    else:
        rate = 0
    freq = chan_freq(channel)
    chan_flags = 0x0080 | 0x0040  # 2 GHz + OFDM
    header = struct.pack("<BBHI", 0, 0, 16, present)
    fields = struct.pack("<BBHHbB", flags, rate, freq, chan_flags, int(rssi), 0)
    return header + fields


def pcap_global_header() -> bytes:
    return struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 2048, LINKTYPE_IEEE802_11_RADIOTAP)


def pcap_record(ts: float, packet: bytes, orig_len: int) -> bytes:
    sec = int(ts)
    usec = int((ts - sec) * 1_000_000)
    incl = len(packet)
    orig = max(orig_len, incl)
    return struct.pack("<IIII", sec, usec, incl, orig) + packet


def build_tzsp(frame: bytes, rssi: int, channel: int) -> bytes:
    hdr = struct.pack("!BBH", 1, 0, 18)
    tags = bytes([0x0A, 0x01, rssi & 0xFF, 0x11, 0x01, channel & 0xFF, 0x01])
    return hdr + tags + frame


def classify_frame(frame: bytes) -> tuple[str, str, str, str | None]:
    if len(frame) < 16:
        return "short", "?", "?", None
    fc = frame[0] | (frame[1] << 8)
    ftype = (fc >> 2) & 0x3
    subtype = (fc >> 4) & 0xF
    addr2 = mac_str(frame[10:16]) if len(frame) >= 16 else "?"
    addr1 = mac_str(frame[4:10]) if len(frame) >= 10 else "?"
    if ftype == 0:
        name = MGMT_SUBTYPES.get(subtype, f"Mgmt-{subtype}")
    elif ftype == 1:
        name = CTRL_SUBTYPES.get(subtype, f"Ctrl-{subtype}")
    elif ftype == 2:
        name = DATA_SUBTYPES.get(subtype, f"Data-{subtype}")
    else:
        name = f"Type{ftype}/{subtype}"
    ssid = extract_ssid(frame, ftype, subtype)
    return name, addr2, addr1, ssid


def extract_ssid(frame: bytes, ftype: int, subtype: int) -> str | None:
    if ftype != 0:
        return None
    if subtype in (8, 5):
        pos = 24 + 12
    elif subtype == 4:
        pos = 24
    else:
        return None
    while pos + 2 <= len(frame):
        tag = frame[pos]
        tlen = frame[pos + 1]
        pos += 2
        if pos + tlen > len(frame):
            break
        if tag == 0:
            raw = bytes(frame[pos : pos + tlen])
            if tlen == 0:
                return "<hidden>"
            return raw.decode("utf-8", errors="replace")[:32]
        pos += tlen
    return None


class PcapWriter:
    def __init__(self, path: str | None):
        self.path = path
        self.fp = None
        if path:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            self.fp = open(path, "wb")
            self.fp.write(pcap_global_header())
            self.fp.flush()

    def write(self, rec: bytes) -> None:
        if self.fp:
            self.fp.write(rec)
            self.fp.flush()

    def close(self) -> None:
        if self.fp:
            self.fp.close()
            self.fp = None


class FifoPcap:
    def __init__(self, path: str):
        self.path = path
        self.fp = open(path, "wb", buffering=0)
        self.fp.write(pcap_global_header())

    def write(self, rec: bytes) -> None:
        self.fp.write(rec)

    def close(self) -> None:
        try:
            self.fp.close()
        except OSError:
            pass


class Decoder:
    def __init__(self):
        self.buf = bytearray()

    def feed(self, chunk: bytes):
        self.buf.extend(chunk)
        while True:
            pkt = self._pop()
            if pkt is None:
                break
            yield pkt

    def _pop(self):
        buf = self.buf
        while True:
            idx = buf.find(MAGIC)
            if idx < 0:
                if len(buf) > 1:
                    del buf[:-1]
                return None
            if idx > 0:
                del buf[:idx]
            if len(buf) < 4:
                return None
            n = buf[2] | (buf[3] << 8)
            if n < 2 or n > MAX_FRAME:
                del buf[:2]
                continue
            need = 4 + n
            if len(buf) < need:
                return None
            blob = bytes(buf[4:need])
            del buf[:need]
            if crc8(blob[:-1]) != blob[-1]:
                continue
            return blob[0], blob[1:-1]


class Monitor:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.lock = threading.Lock()
        self.running = True
        self.connected = False
        self.hello = False
        self.channel = 0
        self.hopping = True
        self.seen = 0
        self.drop = 0
        self.sent = 0
        self.decoded = 0
        self.pps = 0
        self._window = deque()
        self.by_chan = Counter()
        self.by_type = Counter()
        self.macs = set()
        self.ssids = {}
        self.recent = deque(maxlen=14)
        self.status = "opening serial"
        self.wifi_proc = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.pcap = PcapWriter(args.save)
        self.fifo = FifoPcap(args.fifo) if args.fifo else None
        self.ser = None

    def open_serial(self) -> None:
        self.ser = serial.Serial(
            self.args.port,
            self.args.baud,
            timeout=0.05,
            write_timeout=0.2,
        )
        self.connected = True
        self.status = f"serial {self.args.port} @ {self.args.baud}"
        time.sleep(0.2)
        self.ser.reset_input_buffer()
        self.cmd("HELLO")
        if self.args.channel and self.args.channel > 0:
            self.cmd(f"CH {self.args.channel}")
            self.hopping = False
            self.channel = self.args.channel
        else:
            self.cmd("HOP")
            self.cmd(f"HOPMS {self.args.hop_ms}")

    def cmd(self, line: str) -> None:
        if self.ser and self.ser.is_open:
            try:
                self.ser.write((line.strip() + "\n").encode("ascii"))
            except OSError:
                pass

    def launch_wireshark(self) -> None:
        if self.args.no_wireshark:
            return
        try:
            self.wifi_proc = subprocess.Popen(
                [
                    "wireshark",
                    "-k",
                    "-i",
                    "lo",
                    "-f",
                    f"udp port {self.args.tzsp_port}",
                ],
                start_new_session=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            self.status = f"wireshark capturing lo udp/{self.args.tzsp_port}"
        except FileNotFoundError:
            self.status = "wireshark not found; still writing pcap/TZSP"

    def handle_packet(self, body: bytes) -> None:
        if len(body) < 8:
            return
        rssi = struct.unpack("b", body[0:1])[0]
        channel = body[1]
        rate = body[2]
        sig_mode = body[3]
        orig_len = body[6] | (body[7] << 8)
        frame = bytes(body[8:])
        if not frame:
            return
        now = time.time()
        radio = build_radiotap(rssi, channel, rate, sig_mode)
        packet = radio + frame
        rec = pcap_record(now, packet, len(radio) + max(orig_len, len(frame)))
        self.pcap.write(rec)
        if self.fifo:
            try:
                self.fifo.write(rec)
            except OSError:
                pass
        if not self.args.no_tzsp:
            try:
                self.sock.sendto(
                    build_tzsp(frame, rssi, channel),
                    ("127.0.0.1", self.args.tzsp_port),
                )
            except OSError:
                pass

        name, ta, ra, ssid = classify_frame(frame)
        with self.lock:
            self.decoded += 1
            self.channel = channel
            self.by_chan[channel] += 1
            self.by_type[name] += 1
            if ta and ta != "?":
                self.macs.add(ta)
            if ssid:
                self.ssids[ssid] = (rssi, channel, now)
            self._window.append(now)
            cutoff = now - 1.0
            while self._window and self._window[0] < cutoff:
                self._window.popleft()
            self.pps = len(self._window)
            self.recent.appendleft((now, rssi, channel, name, ta, ssid))

    def handle_hello(self, body: bytes) -> None:
        with self.lock:
            self.hello = True
            if len(body) >= 5:
                self.channel = body[3]
                self.hopping = bool(body[4])
            self.status = "ESP8266 sniffer online"

    def handle_stats(self, body: bytes) -> None:
        if len(body) < 14:
            return
        seen, drop, sent = struct.unpack_from("<III", body, 0)
        with self.lock:
            self.seen = seen
            self.drop = drop
            self.sent = sent
            self.channel = body[12]
            self.hopping = bool(body[13])

    def reader_loop(self) -> None:
        dec = Decoder()
        try:
            self.open_serial()
        except serial.SerialException as exc:
            with self.lock:
                self.status = f"serial error: {exc}"
            return
        self.launch_wireshark()
        while self.running:
            try:
                chunk = self.ser.read(2048)
            except serial.SerialException as exc:
                with self.lock:
                    self.status = f"serial error: {exc}"
                    self.connected = False
                time.sleep(0.4)
                continue
            if not chunk:
                continue
            for typ, body in dec.feed(chunk):
                if typ == TYPE_PACKET:
                    self.handle_packet(body)
                elif typ == TYPE_HELLO:
                    self.handle_hello(body)
                elif typ == TYPE_STATS:
                    self.handle_stats(body)

    def stop(self) -> None:
        self.running = False
        try:
            if self.ser:
                self.ser.close()
        except OSError:
            pass
        self.pcap.close()
        if self.fifo:
            self.fifo.close()
        self.sock.close()


def draw(stdscr, mon: Monitor) -> None:
    curses.curs_set(0)
    stdscr.nodelay(True)
    if curses.has_colors():
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_CYAN, -1)
        curses.init_pair(2, curses.COLOR_GREEN, -1)
        curses.init_pair(3, curses.COLOR_YELLOW, -1)
        curses.init_pair(4, curses.COLOR_RED, -1)
        curses.init_pair(5, curses.COLOR_WHITE, -1)
    while mon.running:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        with mon.lock:
            ch = mon.channel
            hop = mon.hopping
            status = mon.status
            pps = mon.pps
            decoded = mon.decoded
            seen = mon.seen
            drop = mon.drop
            macs = len(mon.macs)
            ssids = dict(mon.ssids)
            by_chan = Counter(mon.by_chan)
            by_type = Counter(mon.by_type)
            recent = list(mon.recent)
            hello = mon.hello
        title = " ESP8266 Wi-Fi packet monitor  →  Wireshark "
        try:
            stdscr.addnstr(0, 0, title.ljust(w), w, curses.color_pair(1) | curses.A_BOLD)
            mode = "HOP" if hop else f"HOLD {ch}"
            stdscr.addnstr(
                1,
                0,
                f" {mon.args.port}  {mon.args.baud} baud   ch {ch:02d} [{mode}]   "
                f"{pps:4d} pkt/s   decoded {decoded}   seen {seen} drop {drop}   "
                f"MACs {macs}  SSIDs {len(ssids)}",
                w,
                curses.color_pair(2),
            )
            flag = "firmware OK" if hello else "waiting for ESP8266 hello…"
            stdscr.addnstr(2, 0, f" {status}   {flag}", w, curses.color_pair(3))
            stdscr.addnstr(
                3,
                0,
                f" Wireshark: capture Loopback  |  udp port {mon.args.tzsp_port}  |  "
                f"TZSP → IEEE 802.11   pcap: {mon.args.save or '-'}",
                w,
            )
            stdscr.addnstr(5, 0, " Channels 1–13", w, curses.A_BOLD)
            maxc = max(by_chan.values()) if by_chan else 1
            bar_w = max(10, w - 18)
            for i, c in enumerate(range(1, 14)):
                n = by_chan.get(c, 0)
                fill = int(n * bar_w / maxc) if n else 0
                marker = ">" if c == ch else " "
                bar = "█" * fill
                line = f" {marker}{c:2d} {n:6d} {bar}"
                attr = curses.color_pair(2) if c == ch else curses.color_pair(5)
                stdscr.addnstr(6 + i, 0, line[:w], w, attr)
            y = 20
            stdscr.addnstr(y, 0, " Frame types", w, curses.A_BOLD)
            types = "   ".join(f"{k}:{v}" for k, v in by_type.most_common(8)) or "  (waiting)"
            stdscr.addnstr(y + 1, 0, " " + types, w)
            y = 23
            stdscr.addnstr(y, 0, " SSIDs heard", w, curses.A_BOLD)
            items = sorted(ssids.items(), key=lambda kv: kv[1][0], reverse=True)[:6]
            for i, (ssid, (rssi, c, _)) in enumerate(items):
                stdscr.addnstr(y + 1 + i, 0, f"  {rssi:4d} dBm  ch{c:02d}  {ssid}", w)
            y = 31
            if y < h - 3:
                stdscr.addnstr(y, 0, " Recent frames", w, curses.A_BOLD)
                for i, (ts, rssi, c, name, ta, ssid) in enumerate(recent[: max(0, h - y - 3)]):
                    t = datetime.fromtimestamp(ts).strftime("%H:%M:%S")
                    extra = f'  "{ssid}"' if ssid else ""
                    stdscr.addnstr(
                        y + 1 + i,
                        0,
                        f"  {t}  {rssi:4d}dBm  ch{c:02d}  {name:<12}  {ta}{extra}",
                        w,
                    )
            stdscr.addnstr(
                h - 1,
                0,
                " 1-9/0/a/b/c lock ch 1-13   h hop   w wireshark   q quit ",
                w,
                curses.A_REVERSE,
            )
        except curses.error:
            pass
        stdscr.refresh()
        try:
            key = stdscr.getch()
        except KeyboardInterrupt:
            mon.running = False
            return
        if key in (ord("q"), ord("Q"), 27):
            mon.running = False
            return
        if key in (ord("h"), ord("H")):
            mon.cmd("HOP")
        elif key in (ord("w"), ord("W")):
            mon.launch_wireshark()
        elif key == ord("0"):
            mon.cmd("CH 10")
        elif key in (ord("a"), ord("A")):
            mon.cmd("CH 11")
        elif key in (ord("b"), ord("B")):
            mon.cmd("CH 12")
        elif key in (ord("c"), ord("C")):
            mon.cmd("CH 13")
        elif ord("1") <= key <= ord("9"):
            mon.cmd(f"CH {key - ord('0')}")
        time.sleep(0.05)


def plain_loop(mon: Monitor) -> None:
    last = 0.0
    try:
        while mon.running:
            time.sleep(0.2)
            now = time.time()
            if now - last < 1.0:
                continue
            last = now
            with mon.lock:
                rec = list(mon.recent)[:5]
                print(
                    f"[{datetime.now().strftime('%H:%M:%S')}] "
                    f"ch={mon.channel:02d} {'HOP' if mon.hopping else 'HOLD'} "
                    f"{mon.pps:4d}/s  pkts={mon.decoded} drop={mon.drop} "
                    f"MACs={len(mon.macs)} SSIDs={len(mon.ssids)}  {mon.status}",
                    flush=True,
                )
                for ts, rssi, ch, name, ta, ssid in rec[:3]:
                    extra = f' "{ssid}"' if ssid else ""
                    print(f"    {rssi:4d}dBm ch{ch:02d} {name:<12} {ta}{extra}", flush=True)
    except KeyboardInterrupt:
        mon.running = False


def extcap_interfaces() -> None:
    print("extcap {version=1.0.0}{display=ESP8266 Wi-Fi monitor}{help=file:///usr/share/wireshark}")
    print("interface {value=esp8266dump}{display=ESP8266 Wi-Fi packet monitor}")


def extcap_dlts() -> None:
    print("dlt {number=127}{name=IEEE802_11_RADIO}{display=IEEE 802.11 plus radiotap header}")


def extcap_config() -> None:
    print(
        "arg {number=0}{call=--port}{display=Serial port}{type=string}"
        f"{{default={default_port()}}}{{tooltip=ESP8266 USB serial device}}"
    )
    print(
        "arg {number=1}{call=--baud}{display=Baud rate}{type=unsigned}"
        "{default=921600}{tooltip=Must match firmware (921600)}"
    )
    print(
        "arg {number=2}{call=--channel}{display=Channel (0 = hop 1-13)}{type=integer}"
        "{default=0}{range=0,13}"
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="ESP8266 real-time Wi-Fi monitor for Wireshark")
    p.add_argument("--port", default=default_port())
    p.add_argument("--baud", type=int, default=921600)
    p.add_argument("--channel", type=int, default=0, help="Lock 1-13, or 0 to hop")
    p.add_argument("--hop-ms", type=int, default=280)
    p.add_argument("--tzsp-port", type=int, default=TZSP_PORT)
    p.add_argument("--no-tzsp", action="store_true")
    p.add_argument("--no-wireshark", action="store_true")
    p.add_argument("--plain", action="store_true", help="Log to stdout instead of TUI")
    p.add_argument("--save", default="", help="Write radiotap pcap to this path")
    p.add_argument("--fifo", default="", help="Write pcap to a FIFO (used by Wireshark extcap)")
    p.add_argument("--extcap-interfaces", action="store_true")
    p.add_argument("--extcap-dlts", action="store_true")
    p.add_argument("--extcap-config", action="store_true")
    p.add_argument("--extcap-interface")
    p.add_argument("--extcap-capture-filter", default="")
    p.add_argument("--capture", action="store_true")
    p.add_argument("--extcap-version", action="store_true")
    p.add_argument("--version", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    if args.extcap_version or args.version:
        print("extcap {version=1.0.0}{help=ESP8266 Wi-Fi monitor}")
        return 0
    if args.extcap_interfaces:
        extcap_interfaces()
        return 0
    if args.extcap_dlts:
        extcap_dlts()
        return 0
    if args.extcap_config:
        extcap_config()
        return 0

    if args.capture:
        args.no_wireshark = True
        args.plain = True
        if not args.fifo:
            print("extcap capture requires --fifo", file=sys.stderr)
            return 2

    if not args.save:
        capdir = Path(__file__).resolve().parent.parent / "captures"
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        args.save = str(capdir / f"esp8266-{stamp}.pcap")

    mon = Monitor(args)
    t = threading.Thread(target=mon.reader_loop, name="serial", daemon=True)
    t.start()
    try:
        if args.capture or args.plain or not sys.stdout.isatty():
            plain_loop(mon)
        else:
            curses.wrapper(draw, mon)
    except KeyboardInterrupt:
        mon.running = False
    finally:
        mon.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
