#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
bash "$SCRIPT_DIR/build-8821cu.sh" > "${HOME}/8821.log" 2>&1
rc=$?
echo "rc=$rc"
grep -iE 'error:|undefined|No rule|modpost|relocation|cannot find|No such file' "${HOME}/8821.log" \
  | grep -viE 'warning option|unknown warning' | tail -n 20 || true
ls -l "$SCRIPT_DIR/out/8821cu.ko" 2>&1 || true
