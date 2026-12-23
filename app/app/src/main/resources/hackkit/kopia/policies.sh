#!/usr/bin/env bash
# Usage: bash policies.sh <documents folder> <build folder>
set -euo pipefail
# Documents are irreplaceable: keep them long.
kopia policy set "$1" --keep-latest 10 --keep-daily 14 --keep-weekly 8 --keep-monthly 24 --add-ignore '~$*' --add-ignore '.DS_Store'
# Build files can be made again: keep two copies, skip the bulky parts.
kopia policy set "$2" --keep-latest 2 --keep-hourly 0 --keep-daily 0 --keep-weekly 0 --keep-monthly 0 --keep-annual 0 --add-ignore node_modules --add-ignore '*.tmp'
