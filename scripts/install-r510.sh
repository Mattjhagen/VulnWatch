#!/usr/bin/env bash
# Install Vulnwatch on the R510 (Debian/Ubuntu style Linux with systemd).
# Run from a checkout that already contains dist/client (run `bun install &&
# bun run build` on a build machine first if needed).
set -euo pipefail

PREFIX="${PREFIX:-/opt/vulnwatch}"
DATA_DIR="${VULNWATCH_DATA_DIR:-/var/lib/vulnwatch}"
PORT="${VULNWATCH_PORT:-8787}"
HOST="${VULNWATCH_HOST:-127.0.0.1}"
SERVICE_FILE="/etc/systemd/system/vulnwatch.service"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this installer with sudo: sudo ./scripts/install-r510.sh" >&2
  exit 1
fi

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

if ! command -v python3 >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    echo "Installing python3..."
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y python3
  else
    echo "python3 is missing. Install Python 3.9 or newer first." >&2
    exit 1
  fi
fi

if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'; then
  echo "Python 3.9 or newer is required (found: $(python3 --version 2>&1))." >&2
  exit 1
fi

if [ ! -f "$ROOT/dist/client/index.html" ]; then
  echo "Missing dist/client/index.html." >&2
  echo "On a machine with Bun run: bun install && bun run build" >&2
  echo "Then copy this whole folder (including dist/) to the R510 and run this script again." >&2
  exit 1
fi

if [ ! -d "$ROOT/server/vulnwatch" ]; then
  echo "Missing server/vulnwatch in $ROOT." >&2
  exit 1
fi

if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd was not found. Copy server/, dist/client, bin/vulnwatch, and deploy/vulnwatch.service manually." >&2
  exit 1
fi

echo "Installing Vulnwatch into $PREFIX ..."
install -d "$PREFIX/server" "$PREFIX/dist" "$PREFIX/bin" "$DATA_DIR"
rm -rf "$PREFIX/server/vulnwatch" "$PREFIX/dist/client"
cp -R "$ROOT/server/vulnwatch" "$PREFIX/server/vulnwatch"
find "$PREFIX/server" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
cp -R "$ROOT/dist/client" "$PREFIX/dist/client"
install -m 755 "$ROOT/bin/vulnwatch" "$PREFIX/bin/vulnwatch"
install -m 755 "$ROOT/bin/vulnwatch-tui" "$PREFIX/bin/vulnwatch-tui"
install -d /usr/local/bin
ln -sf "$PREFIX/bin/vulnwatch-tui" /usr/local/bin/vulnwatch-tui
chmod 755 "$PREFIX/server" "$PREFIX/dist" "$PREFIX/bin"

# Keep the unit readable and replace the default paths/port if overridden.
sed \
  -e "s#/opt/vulnwatch#$PREFIX#g" \
  -e "s#/var/lib/vulnwatch#$DATA_DIR#g" \
  -e "s#--port 8787#--port $PORT#" \
  -e "s#--host 127.0.0.1#--host $HOST#" \
  "$ROOT/deploy/vulnwatch.service" > "$SERVICE_FILE"
chmod 644 "$SERVICE_FILE"

# Optional overrides: put KEY=VALUE lines in /etc/default/vulnwatch.
if [ -f /etc/default/vulnwatch ]; then
  if ! grep -q '^EnvironmentFile=' "$SERVICE_FILE"; then
    sed -i '/^\[Service\]/a EnvironmentFile=-/etc/default/vulnwatch' "$SERVICE_FILE"
  fi
fi

systemctl daemon-reload
systemctl enable vulnwatch.service
systemctl restart vulnwatch.service

echo "Waiting for the service to start..."
sleep 2
systemctl --no-pager --full status vulnwatch.service | sed -n '1,18p' || true

echo
echo "Vulnwatch is installed."
echo "  Service:      systemctl status vulnwatch"
echo "  Logs:         journalctl -u vulnwatch -f"
echo "  Data:         $DATA_DIR/vulnwatch.sqlite3"
echo "  TUI on R510:  $PREFIX/bin/vulnwatch tui"
echo "  TUI anywhere: vulnwatch-tui  (attach or create tmux session)"
echo "  Scan now:     $PREFIX/bin/vulnwatch scan"
echo "  Web UI:       ssh -L $PORT:127.0.0.1:$PORT ${SUDO_USER:-root}@<r510-ip>"
echo "                then open http://127.0.0.1:$PORT/app"
echo
echo "Auto-patch mode defaults to 'critical' (installed packages with a critical finding)."
echo "Change it live in the TUI with 'a', or edit /etc/default/vulnwatch:"
echo "  VULNWATCH_AUTO_PATCH=off|critical|all"
echo "  VULNWATCH_INTERVAL=21600"
echo "  VULNWATCH_INTEL=1"
echo "  VULNWATCH_HEALTH_CHECK=1"
echo "  VULNWATCH_TOKEN=<optional bearer token>"
echo "Then run: systemctl restart vulnwatch"
