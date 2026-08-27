#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
PORT="${SERIAL_PORT:-/dev/ttyUSB0}"
exec python3 "$ROOT/host/monitor.py" --port "$PORT" "$@"
