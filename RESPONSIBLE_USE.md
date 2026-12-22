# Responsible Use Policy

`NH Commander` (`com.ambry.nhcommander`) and its companion scripts are built strictly for **authorized, lab-scoped defensive security assessment, device-readiness auditing, and configuration hardening** on hardware you own or have explicit written permission to assess.

## Permitted Use
- Auditing your own Android / NetHunter device readiness (kernel, FBE encryption state, SELinux mode, GPT storage health, chroot services, listening sockets).
- Running read-only TLS, passive wireless posture, and bounded service checks against explicitly allowlisted lab targets.
- Normalizing, deduplicating, and exporting assessment reports (Nmap, OWASP ZAP, SARIF 2.1.0) for remediation tracking.

## Prohibited Use
This repository explicitly excludes and prohibits:
- Offensive exploit payload generation or automated exploitation.
- Credential-cracking or brute-force automation.
- Rogue access points, captive-portal phishing, or wireless deauthentication floods.
- Evasion, obfuscation, or unauthorized binary extraction tooling.
- Assessing any network, host, or device without explicit written authorization.
