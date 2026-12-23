#!/usr/bin/env bash
# Usage: bash offsite.sh <source folder> <encrypted remote:>        shows what would happen
#        bash offsite.sh <source folder> <encrypted remote:> go     really copies
# Changed and deleted files move to old/<date>, nothing is lost.
set -euo pipefail
mode=(--dry-run); if [ "${3:-}" = go ]; then mode=(); fi
rclone sync "$1" "$2current" --backup-dir "$2old/$(date -u +%Y%m%dT%H%M%SZ)" --verbose "${mode[@]}"
if [ "${3:-}" = go ]; then rclone cryptcheck "$1" "$2current"; fi
