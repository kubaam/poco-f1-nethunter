# Contributing to NH Commander

Thank you for contributing to the defensive security assessment workbench.

## Development Setup
- **Python / Tests:** Python 3.10+ and `pytest` (`pytest -v tests/`).
- **Android APK:** JDK 17, Android SDK Platform 34 (`app/setup-sdk.sh`), Gradle 8.7 (`app/build-apk.sh --with-android-test`).
- **Shell Hygiene:** All `.sh` files must use LF (`\n`) line endings and pass `bash -n` and `shellcheck -S warning`.

## Guardrail Rules
1. Keep every feature strictly defensive and lab-scoped.
2. Any target-scoped check must validate against `AllowlistValidator` / `TargetAllowlist`.
3. Provide plain-English **"What it checks"**, **"Risk context"**, and **"Safe rollback"** metadata for every check card.
4. Never commit `.apk`, `.bin`, `.img`, `.png`, or proprietary extracted binaries.
