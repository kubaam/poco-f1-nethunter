#!/usr/bin/env bash
# Usage: bash compare.sh old.spdx.json new.spdx.json  (lines with - are gone, + are new)
set -euo pipefail
packages() { jq -r '.packages[] | select(.versionInfo != null) | "\(.name) \(.versionInfo)"' "$1" | sort -u; }
diff -U0 <(packages "$1") <(packages "$2") | grep -E '^[+-][^+-]' || echo "No package changes"
