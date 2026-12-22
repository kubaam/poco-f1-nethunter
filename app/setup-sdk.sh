#!/usr/bin/env bash
# Idempotent Android SDK + JDK 17 + Gradle 8.7 bootstrap for building NH Commander.
# Supports --dry-run to preview steps without installing or downloading anything.
# Exit codes: 0=success, 2=missing prerequisite, 3=checksum mismatch, 4=install failure
# Rollback: remove "$SDK_DIR" and "$GRADLE_DIR" (no system files altered outside apt).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK_DIR="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/android-sdk}}"
GRADLE_VERSION="8.7"
GRADLE_DIR="${GRADLE_HOME:-$HOME/gradle-${GRADLE_VERSION}}"
CMDLINE_URL="https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"
CMDLINE_SHA256="2d2d50857e4eb553af5a6dc3ad507a17adf43d115264b1afc116f95c92e5e258"
GRADLE_URL="https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip"
GRADLE_SHA256="544c35d6bd849ae8a5ed0b439d1d94a97a1994d3b0a2f431f8b19309d44d8f28"
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    -h|--help)
      echo "Usage: $0 [--dry-run]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

log() { printf '[setup-sdk %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

verify_sha256() {
  local file="$1" expected="$2"
  local actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [ "$actual" != "$expected" ]; then
    echo "SHA-256 mismatch for $file: expected=$expected actual=$actual" >&2
    return 3
  fi
}

if [ "$DRY_RUN" -eq 1 ]; then
  log "DRY-RUN: would verify unzip/curl/sha256sum/java17"
  log "DRY-RUN: would ensure Android SDK in $SDK_DIR (platform 34, build-tools 34.0.0)"
  log "DRY-RUN: would ensure Gradle $GRADLE_VERSION in $GRADLE_DIR"
  log "DRY-RUN: would write sdk.dir=$SDK_DIR to $SCRIPT_DIR/local.properties"
  exit 0
fi

for dep in curl unzip sha256sum; do
  command -v "$dep" >/dev/null 2>&1 || { echo "Missing required tool: $dep" >&2; exit 2; }
done

if ! command -v javac >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    log "Installing OpenJDK 17 headless via apt-get"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq openjdk-17-jdk-headless >/dev/null
  else
    echo "JDK 17 (javac) is missing and apt-get is unavailable." >&2
    exit 2
  fi
fi

mkdir -p "$SDK_DIR/cmdline-tools"
if [ ! -x "$SDK_DIR/cmdline-tools/latest/bin/sdkmanager" ]; then
  log "Downloading Android command-line tools"
  TMP_CT="$(mktemp /tmp/cmdline-tools.XXXXXX.zip)"
  trap 'rm -f "$TMP_CT"' EXIT
  curl -fsSL "$CMDLINE_URL" -o "$TMP_CT"
  verify_sha256 "$TMP_CT" "$CMDLINE_SHA256"
  rm -rf "$SDK_DIR/cmdline-tools/latest" "$SDK_DIR/cmdline-tools/cmdline-tools"
  unzip -q "$TMP_CT" -d "$SDK_DIR/cmdline-tools"
  mv "$SDK_DIR/cmdline-tools/cmdline-tools" "$SDK_DIR/cmdline-tools/latest"
  rm -f "$TMP_CT"
fi

export ANDROID_HOME="$SDK_DIR"
export ANDROID_SDK_ROOT="$SDK_DIR"
export PATH="$SDK_DIR/cmdline-tools/latest/bin:$PATH"

JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")}"
export JAVA_HOME

log "Ensuring Android SDK platform 34 & build-tools 34.0.0"
set +o pipefail
yes | sdkmanager --licenses >/dev/null 2>&1 || true
set -o pipefail
sdkmanager "platform-tools" "platforms;android-34" "build-tools;34.0.0" >/dev/null

if [ ! -x "$GRADLE_DIR/bin/gradle" ]; then
  log "Downloading Gradle $GRADLE_VERSION"
  TMP_GR="$(mktemp /tmp/gradle.XXXXXX.zip)"
  curl -fsSL "$GRADLE_URL" -o "$TMP_GR"
  verify_sha256 "$TMP_GR" "$GRADLE_SHA256"
  unzip -q "$TMP_GR" -d "$(dirname "$GRADLE_DIR")"
  rm -f "$TMP_GR"
fi

printf 'sdk.dir=%s\n' "$SDK_DIR" > "$SCRIPT_DIR/local.properties"
log "Toolchain ready: $("$GRADLE_DIR/bin/gradle" -v | grep '^Gradle ')"
