#!/usr/bin/env bash
# Photo archive backup. Usage: bash photos.sh <photo folder>. Set BORG_REPO and BORG_PASSPHRASE first.
set -euo pipefail
: "${BORG_REPO:?}" "${BORG_PASSPHRASE:?}"
borg info >/dev/null 2>&1 || borg init --encryption=repokey-blake2
(cd "$1" && borg create --stats "::photos-{now:%Y-%m-%dT%H%M%S}" .)
borg prune --glob-archives 'photos-*' --keep-daily 7 --keep-weekly 4 --keep-monthly 12
borg compact
free="$(df --output=pcent "$BORG_REPO" | tail -n 1 | tr -dc 0-9)"
if [ "$free" -ge 85 ]; then echo "ALERT: the backup disk is ${free}% full"; fi
