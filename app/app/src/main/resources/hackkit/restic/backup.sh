#!/usr/bin/env bash
# Daily encrypted backup. Usage: bash backup.sh <folder>
# RESTIC_REPOSITORY says where backups go, RESTIC_PASSWORD_FILE holds the key.
# Keep a printed copy of that password away from the backup: without it the data is gone.
set -euo pipefail
: "${RESTIC_REPOSITORY:?}" "${RESTIC_PASSWORD_FILE:?}"
restic cat config >/dev/null 2>&1 || restic init
restic backup --tag daily "$1"
restic forget --tag daily --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
restic check
