python check_spdx.py good.spdx.json
say "The same file without the download location"
jq 'del(.packages[0].downloadLocation)' good.spdx.json > "$HK_WORK/broken.spdx.json"
if python check_spdx.py "$HK_WORK/broken.spdx.json"; then exit 1; fi
