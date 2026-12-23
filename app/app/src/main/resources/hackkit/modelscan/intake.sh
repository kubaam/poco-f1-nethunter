#!/usr/bin/env bash
# Intake gate: move a model file to approved/, quarantine/ or manual-review/.
# The file is only scanned, never loaded. Usage: bash intake.sh <file> <base folder>
set -euo pipefail
file="$1"; base="${2:-.}"
mkdir -p "$base/approved" "$base/quarantine" "$base/manual-review"
code=0
modelscan -p "$file" >"$base/last-scan.log" 2>&1 || code=$?
case "$code" in
  0) next=approved ;;        # scanned, nothing found
  1) next=quarantine ;;      # unsafe operators found
  *) next=manual-review ;;   # scan error or unsupported format
esac
mv "$file" "$base/$next/"
echo "$(basename "$file") -> $next (scanner exit code $code)"
