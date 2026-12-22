#!/bin/bash
# Re-install the metapackages that a transient DNS failure skipped, and bring up
# the Metasploit DB. Run inside the Kali chroot as root. Idempotent.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
APT=(apt-get -y -o Dpkg::Options::="--force-confold")
log(){ echo "[$(date -u +%FT%TZ)] $*"; }

log "apt update"
apt-get update

log "fix any half-configured state"
dpkg --configure -a || true
"${APT[@]}" --fix-broken install || true

for p in kali-linux-nethunter kali-tools-wireless; do
  log "install $p"
  "${APT[@]}" --fix-missing install "$p" || log "[!] still failed: $p"
done

# Metasploit DB: postgres needs /run and a started cluster inside the chroot.
mkdir -p /run /var/run
if command -v pg_ctlcluster >/dev/null; then
  PGVER=$(ls /etc/postgresql 2>/dev/null | head -1)
  [ -n "$PGVER" ] && pg_ctlcluster "$PGVER" main start 2>/dev/null || true
fi
msfdb init 2>/dev/null || msfdb reinit 2>/dev/null || log "[!] msfdb not initialized (start postgres manually later)"

log "verify core tools"
for t in nmap msfconsole aircrack-ng bettercap wifite hydra iw airmon-ng; do
  command -v "$t" >/dev/null && echo "  ok $t" || echo "  MISSING $t"
done
log "kali-finish done"
