#!/usr/bin/env bash
# Turns on gitsign for one repository only. Undo: git config --local --unset commit.gpgsign
set -euo pipefail
cd "${1:?folder of the repository}"
git config --local commit.gpgsign true
git config --local tag.gpgsign true
git config --local gpg.x509.program gitsign
git config --local gpg.format x509
