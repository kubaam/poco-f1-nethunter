#!/usr/bin/env bash
# SecAudit Studio - Idempotent Linux Auto-Setup, Hardware Check & Launcher
# Usage: ./scripts/autosetup.sh [--start] [--no-install] [--host 127.0.0.1] [--port 8788]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
START_DAEMON=0
DO_INSTALL=1
BIND_HOST="127.0.0.1"
BIND_PORT="8788"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --start) START_DAEMON=1 ;;
    --no-install) DO_INSTALL=0 ;;
    --host) shift; BIND_HOST="${1:-127.0.0.1}" ;;
    --port) shift; BIND_PORT="${1:-8788}" ;;
    -h|--help)
      echo "Usage: $0 [--start] [--no-install] [--host 127.0.0.1] [--port 8788]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

echo "[autosetup] Root: $ROOT_DIR"

PKG_MGR="unknown"
if command -v apt-get >/dev/null 2>&1; then
  PKG_MGR="apt"
elif command -v dnf >/dev/null 2>&1; then
  PKG_MGR="dnf"
elif command -v pacman >/dev/null 2>&1; then
  PKG_MGR="pacman"
elif command -v zypper >/dev/null 2>&1; then
  PKG_MGR="zypper"
fi
echo "[autosetup] Package manager: $PKG_MGR"

run_priv() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    echo "[autosetup] WARN: root/sudo unavailable, skipping privileged step: $*" >&2
    return 1
  fi
}

if [ "$DO_INSTALL" -eq 1 ] && [ "$PKG_MGR" != "unknown" ]; then
  case "$PKG_MGR" in
    apt)
      run_priv apt-get update -y || true
      run_priv apt-get install -y nmap iw iproute2 rfkill tshark tcpdump bluez python3 python3-venv python3-pip nodejs npm || true
      ;;
    dnf)
      run_priv dnf install -y nmap iw iproute rfkill wireshark-cli tcpdump bluez python3 python3-pip nodejs npm || true
      ;;
    pacman)
      run_priv pacman -Sy --noconfirm nmap iw iproute2 util-linux tshark tcpdump bluez bluez-utils python python-pip nodejs npm || true
      ;;
    zypper)
      run_priv zypper --non-interactive install nmap iw iproute2 rfkill tshark tcpdump bluez python3 python3-pip nodejs npm || true
      ;;
  esac
fi

echo "[autosetup] Tool & Capability Verification:"
for bin in python3 nmap iw ip rfkill tshark tcpdump bluetoothctl node npm; do
  if command -v "$bin" >/dev/null 2>&1; then
    echo "  [OK] $bin -> $(command -v "$bin")"
  else
    echo "  [MISSING] $bin"
  fi
done

if command -v iw >/dev/null 2>&1; then
  echo "[autosetup] Regulatory domain:"
  iw reg get | head -n 4 || true
fi

if [ -r /proc/self/status ]; then
  grep -E "^Cap(Eff|Prm):" /proc/self/status || true
fi

echo "[autosetup] Python venv & backend dependencies..."
VENV_DIR="$ROOT_DIR/.venv"
if [ ! -d "$VENV_DIR" ]; then
  python3 -m venv "$VENV_DIR"
fi
"$VENV_DIR/bin/python" -m pip install --upgrade pip >/dev/null
"$VENV_DIR/bin/pip" install -r "$ROOT_DIR/backend/requirements.txt"

if command -v npm >/dev/null 2>&1 && [ -f "$ROOT_DIR/frontend/package.json" ]; then
  echo "[autosetup] Building React + TypeScript + Tailwind frontend..."
  (cd "$ROOT_DIR/frontend" && npm install && npm run build)
fi

echo "[autosetup] Running deterministic self-test..."
(cd "$ROOT_DIR" && "$VENV_DIR/bin/python" -m backend.selftest)

if [ "$START_DAEMON" -eq 1 ]; then
  echo "[autosetup] Starting SecAudit Studio on http://$BIND_HOST:$BIND_PORT ..."
  cd "$ROOT_DIR"
  exec "$VENV_DIR/bin/uvicorn" backend.main:app --host "$BIND_HOST" --port "$BIND_PORT"
fi

echo "[autosetup] Setup complete. Run: cd '$ROOT_DIR' && .venv/bin/uvicorn backend.main:app --host $BIND_HOST --port $BIND_PORT"
