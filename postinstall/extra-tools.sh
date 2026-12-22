#!/usr/bin/env bash
# Install optional defensive hardening & telemetry adapters inside the Kali chroot.
# Strictly white-hat defensive packages only; per-package fallback on failure.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
log(){ echo "[$(date -u +%FT%TZ)] $*"; }

apt-get update || true

PKGS=(
  lynis chkrootkit rkhunter debsums aide
  nmap openssl testssl.sh iproute2 iw ethtool tcpdump tshark
  jq python3-venv sqlite3 curl ca-certificates
)
APT=(apt-get install -y -o Dpkg::Options::="--force-confold")
if ! "${APT[@]}" "${PKGS[@]}"; then
  fail=()
  for p in "${PKGS[@]}"; do
    "${APT[@]}" "$p" >/dev/null 2>&1 || fail+=("$p")
  done
  log "apt not installed: ${fail[*]:-none}"
fi

log "verify"
for t in nmap openssl iw ip ss lynis chkrootkit jq python3 sqlite3; do
  command -v "$t" >/dev/null 2>&1 && echo "ok  $t" || echo "fallback $t"
done
log "extra-tools done"
