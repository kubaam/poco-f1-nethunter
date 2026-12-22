#!/bin/bash
# Final verification inside the Kali chroot.
echo "=== tools ==="
miss=""
for t in nmap msfconsole aircrack-ng bettercap wifite hydra iw airmon-ng \
         hcxdumptool bully reaver mdk4 responder netexec nuclei ffuf gobuster sqlmap; do
  if command -v "$t" >/dev/null; then echo "ok  $t"; else echo "MISSING $t"; miss="$miss $t"; fi
done
echo "missing:${miss:- none}"
echo "=== wireless helpers ==="
for h in wext wmon wscan; do command -v "$h" >/dev/null && echo "ok  $h" || echo "MISSING $h"; done
echo "=== wifi monitor capability (internal) ==="
iw phy phy0 info 2>/dev/null | grep -A6 "Supported interface modes" | grep -E "monitor|managed" | head -3
