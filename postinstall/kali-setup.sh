#!/usr/bin/env bash
# Runs INSIDE the Kali NetHunter chroot (as root). Idempotently installs strictly
# defensive assessment, hardening, TLS inspection, and telemetry packages.
# Rollback: packages are standard Debian/Kali apt packages; remove via `apt-get purge`.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
LOG=/root/kali-setup.log
exec > >(tee -a "$LOG") 2>&1

echo "[*] $(date -u +%FT%TZ) kali-setup (defensive) start"

echo "deb http://http.kali.org/kali kali-rolling main contrib non-free non-free-firmware" > /etc/apt/sources.list
apt-get update || { apt-get install -y --allow-unauthenticated kali-archive-keyring && apt-get update; }
apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" full-upgrade

PKGS=(
  nmap openssl iproute2 iw ethtool tcpdump tshark lynis chkrootkit
  python3 python3-pip python3-venv git tmux cron jq curl wget openssh-server
  postgresql sqlite3 ca-certificates firmware-realtek firmware-atheros firmware-misc-nonfree
)
APT_OPTS=(-y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold")
if ! apt-get install "${APT_OPTS[@]}" "${PKGS[@]}"; then
  failed=()
  for p in "${PKGS[@]}"; do
    apt-get install "${APT_OPTS[@]}" "$p" || failed+=("$p")
  done
  echo "[!] not installed: ${failed[*]:-none}"
fi

service postgresql start || true

mkdir -p /root/.ssh && chmod 700 /root/.ssh
sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config

cat > /usr/local/bin/nh-update <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update && apt-get -y -o Dpkg::Options::="--force-confold" full-upgrade
apt-get -y autoremove --purge
echo "[nh-update] $(date -u +%FT%TZ) ok" >> /var/log/nh-update.log
EOF
chmod 755 /usr/local/bin/nh-update
( crontab -l 2>/dev/null | grep -v nh-update || true; echo "0 4 * * 0 /usr/local/bin/nh-update" ) | crontab -

apt-get -y autoremove --purge && apt-get clean
echo "[+] $(date -u +%FT%TZ) kali-setup done"
