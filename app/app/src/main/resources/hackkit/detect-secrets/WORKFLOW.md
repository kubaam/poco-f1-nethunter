# Baseline workflow
1. Triage once: `detect-secrets scan > .secrets.baseline`, then `detect-secrets audit .secrets.baseline`.
2. Owner: name one person who approves every baseline change.
3. New commits: `git diff --staged --name-only -z | xargs -0 detect-secrets-hook --baseline .secrets.baseline`.
4. Confirmed exposure: report file and line only, revoke, replace, then update the baseline.
