#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
PORT="${SERIAL_PORT:-/dev/ttyUSB0}"
FQBN="${FQBN:-esp8266:esp8266:nodemcuv2}"

find_cli() {
  if [[ -n "${ARDUINO_CLI:-}" && -x "${ARDUINO_CLI}" ]]; then
    echo "$ARDUINO_CLI"
    return
  fi
  if command -v arduino-cli >/dev/null 2>&1; then
    command -v arduino-cli
    return
  fi
  local cand
  for cand in \
    "$HOME/Downloads/arduino-ide_2.3.10_Linux_64bit/resources/app/lib/backend/resources/arduino-cli" \
    "$HOME/.arduino15/packages/arduino-cli" \
    /usr/bin/arduino-cli \
    /usr/local/bin/arduino-cli
  do
    if [[ -x "$cand" ]]; then
      echo "$cand"
      return
    fi
  done
  return 1
}

CLI="$(find_cli || true)"
export ARDUINO_DIRECTORIES_DATA="${ARDUINO_DIRECTORIES_DATA:-$HOME/.arduino15}"
export ARDUINO_DIRECTORIES_USER="${ARDUINO_DIRECTORIES_USER:-$HOME/Arduino}"

if [[ -z "$CLI" || ! -x "$CLI" ]]; then
  echo "arduino-cli not found. Install Arduino CLI or set ARDUINO_CLI." >&2
  exit 1
fi

echo "Compiling $FQBN …"
"$CLI" compile --fqbn "$FQBN" "$ROOT"

echo "Uploading to $PORT …"
"$CLI" upload -p "$PORT" --fqbn "$FQBN" "$ROOT"
echo "Flash complete. Firmware baud is 921600."
