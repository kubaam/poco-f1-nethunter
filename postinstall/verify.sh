#!/usr/bin/env bash
# Read-only defensive verification inside the Kali chroot.
# Checks diagnostic tools, wireless passive helpers, and service readiness.
set -uo pipefail

echo "=== defensive assessment tools ==="
miss=""
for t in nmap openssl iw ip ss python3 jq tmux sqlite3 curl; do
  if command -v "$t" >/dev/null 2>&1; then
    echo "ok      $t"
  else
    echo "MISSING $t"
    miss="$miss $t"
  fi
done

echo "=== nethunter kali suite ==="
for t in aircrack-ng airodump-ng wifite hcxdumptool bettercap responder sqlmap hydra nikto gobuster ffuf msfconsole macchanger tcpdump tshark kismet tigervncserver mitmproxy wpscan john hashcat; do
  if command -v "$t" >/dev/null 2>&1; then
    echo "ok      $t"
  else
    echo "opt-off $t"
  fi
done

echo "=== optional hardening adapters ==="
for opt in lynis chkrootkit testssl.sh; do
  if command -v "$opt" >/dev/null 2>&1; then
    echo "ok      $opt"
  else
    echo "fallback $opt (built-in rules active)"
  fi
done

echo "=== wireless passive helpers ==="
for h in wext wscan; do
  if command -v "$h" >/dev/null 2>&1; then echo "ok      $h"; else echo "MISSING $h"; fi
done

echo "=== internal wifi capability (read-only) ==="
iw phy phy0 info 2>/dev/null | grep -A6 "Supported interface modes" | grep -E "managed|AP|monitor" | head -n 4 || true

echo "missing_required:${miss:- none}"
[ -z "$miss" ]
