# Secret policy
1. A blocked commit is never bypassed with --no-verify.
2. False positive: a second person confirms it, then add the fingerprint to `.gitleaksignore` with a reason.
3. Real secret: revoke it first, issue a new one, check access logs, then clean the Git history.
4. Never paste the value into chat or a ticket. Use the file name and line number.
