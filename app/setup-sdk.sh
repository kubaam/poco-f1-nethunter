#!/bin/bash
# Install JDK 17 + Android SDK (cmdline-tools, platform 34, build-tools 34) + Gradle 8.7
# in WSL so the NH Commander APK can be built with ./gradlew assembleDebug.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
SDK="$HOME/android-sdk"
log(){ echo "[$(date -u +%H:%M:%S)] $*"; }

log "apt deps"
apt-get update -qq
apt-get install -y -qq openjdk-17-jdk-headless unzip wget curl >/dev/null

mkdir -p "$SDK/cmdline-tools"
if [ ! -x "$SDK/cmdline-tools/latest/bin/sdkmanager" ]; then
  log "cmdline-tools"
  wget -q https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip -O /tmp/ct.zip
  rm -rf "$SDK/cmdline-tools/latest" "$SDK/cmdline-tools/cmdline-tools"
  unzip -q /tmp/ct.zip -d "$SDK/cmdline-tools"
  mv "$SDK/cmdline-tools/cmdline-tools" "$SDK/cmdline-tools/latest"
fi
export ANDROID_HOME="$SDK" ANDROID_SDK_ROOT="$SDK"
export PATH="$SDK/cmdline-tools/latest/bin:$PATH"
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-arm64
[ -d "$JAVA_HOME" ] || JAVA_HOME=$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")
export JAVA_HOME

log "sdk packages"
yes | sdkmanager --licenses >/dev/null 2>&1 || true
sdkmanager "platform-tools" "platforms;android-34" "build-tools;34.0.0" >/dev/null

log "gradle 8.7"
if [ ! -x "$HOME/gradle-8.7/bin/gradle" ]; then
  wget -q https://services.gradle.org/distributions/gradle-8.7-bin.zip -O /tmp/g.zip
  unzip -q /tmp/g.zip -d "$HOME"
fi
"$HOME/gradle-8.7/bin/gradle" -v | grep Gradle
echo "sdk.dir=$SDK" > /mnt/c/Users/jakub/Desktop/nethunter+++/app/local.properties
log "toolchain ready"
