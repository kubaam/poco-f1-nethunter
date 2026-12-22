#!/bin/bash
# Install a broad set of extra offensive-security tools (arm64 Kali). Per-package
# fallback so one missing package never blocks the rest. Runs in the Kali chroot.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive
log(){ echo "[$(date -u +%FT%TZ)] $*"; }
apt-get update

PKGS=(
  # Active Directory / Windows
  bloodhound.py certipy-ad ldapdomaindump mitm6 kerbrute impacket-scripts
  enum4linux-ng evil-winrm smbmap crackmapexec powershell-empire
  # Recon / attack surface
  bbot feroxbuster amass gowitness katana naabu dnsx httpx-toolkit
  subfinder assetfinder waybackurls gau whatweb wafw00f dnsrecon fierce
  # C2 / post-exploitation / pivot
  chisel ligolo-ng pwncat sliver seclists
  # Phishing / social
  set gophish
  # Wi-Fi / radio extras
  pixiewps bully reaver cowpatty mdk4 wifite bettercap
  # Passwords / hashes
  hashcat john hydra hashid name-that-hash
  # Bluetooth
  bluez bluez-tools
  # Web / misc
  nikto wpscan dirb gobuster commix xsstrike dalfox
)
APT="apt-get install -y -o Dpkg::Options::=--force-confold"
if ! $APT "${PKGS[@]}"; then
  fail=()
  for p in "${PKGS[@]}"; do $APT "$p" >/dev/null 2>&1 || fail+=("$p"); done
  log "apt not installed:${fail[*]:- none}"
fi

# pipx tools not in apt (installed to /root/.local/bin)
command -v pipx >/dev/null || apt-get install -y pipx
export PATH="$PATH:/root/.local/bin"
for t in \
  "git+https://github.com/Pennyw0rth/NetExec" \
  "coercer" \
  "adidnsdump" \
  "pywerview"; do
  pipx install "$t" >/dev/null 2>&1 || log "[!] pipx failed: $t"
done

log "verify"
for t in bloodhound-python certipy mitm6 kerbrute nxc crackmapexec evil-winrm \
         bbot feroxbuster amass gowitness naabu dnsx httpx nuclei \
         chisel pwncat setoolkit hashcat john hydra nikto wpscan \
         pixiewps bettercap; do
  command -v "$t" >/dev/null 2>&1 && echo "ok  $t" || echo "MISS $t"
done
log "extra-tools done"
