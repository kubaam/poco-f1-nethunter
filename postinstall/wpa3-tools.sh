#!/bin/bash
# Install internal-only Wi-Fi attack tooling (evil twin / captive portal / enterprise
# cred theft / PMKID) that works against WPA2 and WPA3 without monitor or injection.
# Runs inside the Kali chroot as root. Idempotent.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
log(){ echo "[$(date -u +%FT%TZ)] $*"; }

apt-get update
# airgeddon: evil-twin/captive-portal orchestrator. eaphammer: WPA-Enterprise cred theft
# + hostapd-mana. wifiphisher: captive-portal phishing. hcxtools: PMKID/transition downgrade.
for p in airgeddon eaphammer wifiphisher hostapd-mana dnsmasq lighttpd \
         hcxtools hcxdumptool iptables dnschef isc-dhcp-server; do
  apt-get install -y -o Dpkg::Options::="--force-confold" "$p" || log "[!] failed: $p"
done

log "verify"
for t in airgeddon eaphammer wifiphisher hostapd-mana hostapd dnsmasq lighttpd \
         hcxpcapngtool iptables dnschef; do
  command -v "$t" >/dev/null && echo "ok  $t" || echo "MISS $t"
done
log "wpa3-tools done"
