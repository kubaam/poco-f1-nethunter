#!/usr/bin/env bash
# Recover any half-configured apt state and verify defensive chroot diagnostics.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
APT=(apt-get -y -o Dpkg::Options::="--force-confold")
log(){ echo "[$(date -u +%FT%TZ)] $*"; }

log "apt update"
apt-get update || true

log "repair dpkg state"
dpkg --configure -a || true
"${APT[@]}" --fix-broken install || true

for p in nmap openssl iproute2 iw python3 jq tmux sqlite3 lynis; do
  "${APT[@]}" --fix-missing install "$p" || log "[!] skipped: $p"
done

mkdir -p /run /var/run
if command -v pg_ctlcluster >/dev/null 2>&1; then
  PGVER="$(find /etc/postgresql -maxdepth 1 -mindepth 1 -printf '%f\n' 2>/dev/null | head -n 1 || true)"
  [ -n "$PGVER" ] && pg_ctlcluster "$PGVER" main start 2>/dev/null || true
fi

log "verify core defensive tools"
for t in nmap openssl iw ip ss python3 jq sqlite3; do
  command -v "$t" >/dev/null 2>&1 && echo "  ok $t" || echo "  MISSING $t"
done
log "kali-finish done"
