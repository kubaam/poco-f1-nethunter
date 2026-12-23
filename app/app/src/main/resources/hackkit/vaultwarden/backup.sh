#!/usr/bin/env bash
# Usage: bash backup.sh <vw-data folder> <backup folder>
# Uses SQLite's own backup, which is safe while the server is running.
set -euo pipefail
data="$1"; target="$2/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$target"
sqlite3 "$data/db.sqlite3" ".backup '$target/db.sqlite3'"
for item in attachments sends config.json rsa_key.pem; do
  if [ -e "$data/$item" ]; then cp -a "$data/$item" "$target/"; fi
done
[ "$(sqlite3 "$target/db.sqlite3" 'PRAGMA integrity_check;')" = ok ]
echo "$target"
