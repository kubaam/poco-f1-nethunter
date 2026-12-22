#!/usr/bin/env bash
# Idempotent build + unit test script for NH Commander APK.
# Usage: ./build-apk.sh [--dry-run] [--skip-tests] [--with-android-test] [--release]
# Exit codes: 0=success, 2=missing toolchain, 4=build/test failure
# Rollback: rm -rf app/build app/app/build
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK_DIR="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/android-sdk}}"
GRADLE_BIN="${GRADLE_BIN:-}"
DRY_RUN=0
SKIP_TESTS=0
WITH_ANDROID_TEST=0
BUILD_RELEASE=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --skip-tests) SKIP_TESTS=1 ;;
    --with-android-test) WITH_ANDROID_TEST=1 ;;
    --release) BUILD_RELEASE=1 ;;
    -h|--help)
      echo "Usage: $0 [--dry-run] [--skip-tests] [--with-android-test] [--release]"
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

if [ -z "$GRADLE_BIN" ]; then
  if [ -x "$HOME/gradle-8.7/bin/gradle" ]; then
    GRADLE_BIN="$HOME/gradle-8.7/bin/gradle"
  elif command -v gradle >/dev/null 2>&1; then
    GRADLE_BIN="$(command -v gradle)"
  elif [ -x "$SCRIPT_DIR/gradlew" ]; then
    GRADLE_BIN="$SCRIPT_DIR/gradlew"
  fi
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "[build-apk] DRY-RUN: script_dir=$SCRIPT_DIR sdk=$SDK_DIR gradle=${GRADLE_BIN:-missing}"
  echo "[build-apk] DRY-RUN: tasks: $([ "$SKIP_TESTS" -eq 0 ] && echo 'testDebugUnitTest ')assembleDebug$([ "$WITH_ANDROID_TEST" -eq 1 ] && echo ' assembleDebugAndroidTest')$([ "$BUILD_RELEASE" -eq 1 ] && echo ' assembleRelease')"
  exit 0
fi

[ -n "$GRADLE_BIN" ] || { echo "Gradle not found; run ./setup-sdk.sh first." >&2; exit 2; }
[ -d "$SDK_DIR" ] || { echo "Android SDK not found at $SDK_DIR; run ./setup-sdk.sh first." >&2; exit 2; }
command -v javac >/dev/null 2>&1 || { echo "JDK 17 (javac) not found." >&2; exit 2; }

JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"
export JAVA_HOME
export ANDROID_HOME="$SDK_DIR"
export ANDROID_SDK_ROOT="$SDK_DIR"
export PATH="$SDK_DIR/platform-tools:$PATH"

cd "$SCRIPT_DIR"
printf 'sdk.dir=%s\n' "$SDK_DIR" > local.properties

TASKS=()
[ "$SKIP_TESTS" -eq 0 ] && TASKS+=("testDebugUnitTest")
TASKS+=("assembleDebug")
[ "$WITH_ANDROID_TEST" -eq 1 ] && TASKS+=("assembleDebugAndroidTest")
[ "$BUILD_RELEASE" -eq 1 ] && TASKS+=("assembleRelease")

echo "[build-apk] Running: $GRADLE_BIN ${TASKS[*]} --no-daemon"
"$GRADLE_BIN" "${TASKS[@]}" --no-daemon

echo "=== Built APKs (SHA-256) ==="
while IFS= read -r apk; do
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$apk"
  else
    ls -lh "$apk"
  fi
done < <(find "$SCRIPT_DIR/app/build/outputs/apk" -name '*.apk' -type f | sort)
