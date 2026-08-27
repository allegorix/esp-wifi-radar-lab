#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export ESP8266_PORT="${ESP8266_PORT:-/dev/ttyUSB0}"
export ESP32_PORT="${ESP32_PORT:-/dev/ttyUSB1}"
export HTTP_PORT="${HTTP_PORT:-8766}"
echo "3D Wi-Fi radar → http://127.0.0.1:${HTTP_PORT}"
exec python3 server.py
