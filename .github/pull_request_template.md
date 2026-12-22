## Summary
Describe the defensive improvement, bug fix, or test coverage added by this PR.

## Defensive Guardrail Checklist
- [ ] Strictly white-hat and lab-scoped (no exploit payloads, credential cracking, rogue AP/deauth, or evasion builders)
- [ ] Enforces explicit target allowlist (`TargetAllowlist` / `AllowlistValidator`) for any network/TLS check
- [ ] Supports Dry-Run preview mode and documents Safe Rollback
- [ ] Emits structured UTC audit log entries
- [ ] No proprietary/extracted binaries or `.apk`/`.bin`/`.img` files staged

## Verification
- [ ] `pytest -v tests/`
- [ ] `bash -n` and `shellcheck` clean on modified `.sh` scripts
- [ ] `./gradlew testDebugUnitTest assembleDebug` passes
- [ ] State whether on-device verification ran on `REAL_HARDWARE` or `MOCKED_FIXTURE`
