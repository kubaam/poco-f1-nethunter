#!/bin/bash
# Build the NH Commander debug APK in WSL using the installed SDK + Gradle 8.7.
set -uo pipefail
export ANDROID_HOME="$HOME/android-sdk" ANDROID_SDK_ROOT="$HOME/android-sdk"
export JAVA_HOME=/usr/lib/jvm/java-17-openjdk-arm64
[ -d "$JAVA_HOME" ] || JAVA_HOME=$(dirname "$(dirname "$(readlink -f "$(command -v javac)")")")
export JAVA_HOME
export PATH="$HOME/gradle-8.7/bin:$ANDROID_HOME/platform-tools:$PATH"
cd /mnt/c/Users/jakub/Desktop/nethunter+++/app
echo "sdk.dir=$ANDROID_HOME" > local.properties
# generate wrapper once (so ./gradlew exists for the repo), then build
gradle wrapper --gradle-version 8.7 >/dev/null 2>&1 || true
gradle assembleDebug --no-daemon 2>&1 | tail -40
echo "=== apk ==="
find . -name '*.apk' -path '*debug*' 2>/dev/null
