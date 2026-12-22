#!/bin/bash
# Runs INSIDE the Kali NetHunter chroot (as root). Updates everything and installs
# the white-hat / automation toolset. Idempotent: safe to re-run.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
LOG=/root/kali-setup.log
exec > >(tee -a "$LOG") 2>&1

echo "[*] $(date -u +%FT%TZ) kali-setup start"

# Kali rolling mirror; refresh keyring first so apt does not fail on expired keys.
echo "deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware" > /etc/apt/sources.list
apt-get update || { apt-get install -y --allow-unauthenticated kali-archive-keyring && apt-get update; }

apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" full-upgrade

# Metapackages: NetHunter default set + wireless + web + passwords + automation runtime.
PKGS=(
  kali-linux-nethunter kali-tools-wireless kali-tools-web kali-tools-passwords
  kali-tools-information-gathering kali-tools-sniffing-spoofing kali-tools-exploitation
  metasploit-framework nmap masscan bettercap aircrack-ng hcxdumptool hcxtools
  wifite reaver bully hostapd-mana mdk4 responder impacket-scripts netexec
  nuclei subfinder httpx-toolkit ffuf gobuster sqlmap
  python3-pip python3-venv pipx git tmux cron jq curl wget openssh-server
  firmware-realtek firmware-atheros firmware-misc-nonfree
)
APT_OPTS=(-y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold")
# One missing/renamed package must not block the rest: fall back to per-package installs.
if ! apt-get install "${APT_OPTS[@]}" "${PKGS[@]}"; then
  failed=()
  for p in "${PKGS[@]}"; do apt-get install "${APT_OPTS[@]}" "$p" || failed+=("$p"); done
  echo "[!] not installed: ${failed[*]:-none}"
fi

# Metasploit DB so msfconsole starts with workspace support.
service postgresql start
msfdb init || msfdb reinit

# Nuclei templates and Metasploit modules to latest.
nuclei -update-templates || true   # network hiccup must not abort the whole setup

# SSH into the chroot from the PC (key auth only).
mkdir -p /root/.ssh && chmod 700 /root/.ssh
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config

# Automation: weekly self-update job (Sunday 04:00).
cat > /usr/local/bin/nh-update <<'EOF'
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update && apt-get -y -o Dpkg::Options::="--force-confold" full-upgrade
apt-get -y autoremove --purge
nuclei -update-templates || true
echo "[nh-update] $(date -u +%FT%TZ) ok" >> /var/log/nh-update.log
EOF
chmod 755 /usr/local/bin/nh-update
( crontab -l 2>/dev/null | grep -v nh-update; echo "0 4 * * 0 /usr/local/bin/nh-update" ) | crontab -

apt-get -y autoremove --purge && apt-get clean
echo "[+] $(date -u +%FT%TZ) kali-setup done"
