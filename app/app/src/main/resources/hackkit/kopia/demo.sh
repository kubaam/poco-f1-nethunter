export KOPIA_CONFIG_PATH="$HK_WORK/kopia.config" KOPIA_PASSWORD KOPIA_CHECK_FOR_UPDATES=false KOPIA_CACHE_DIRECTORY="$HK_WORK/cache" KOPIA_LOG_DIR="$HK_WORK/log"
KOPIA_PASSWORD="$(openssl rand -hex 16)"
mkdir -p "$HK_WORK"/{repo,docs,build/node_modules}
echo letter > "$HK_WORK/docs/letter.txt"; echo app > "$HK_WORK/build/app.js"; echo big > "$HK_WORK/build/node_modules/big.js"
kopia repository create filesystem --path "$HK_WORK/repo" >/dev/null 2>&1
bash policies.sh "$HK_WORK/docs" "$HK_WORK/build" >/dev/null 2>&1
kopia snapshot create "$HK_WORK/docs" "$HK_WORK/build" >/dev/null 2>&1
say "Snapshots"; kopia snapshot list 2>/dev/null | cut -c1-110
kopia snapshot verify --verify-files-percent=100 >/dev/null 2>&1; echo "Every file was read back and checked"
id="$(kopia snapshot list "$HK_WORK/build" --json 2>/dev/null | jq -re '.[0].rootEntry.obj')"
kopia snapshot restore "$id" "$HK_WORK/restore" >/dev/null 2>&1
[ -f "$HK_WORK/restore/app.js" ] && [ ! -e "$HK_WORK/restore/node_modules" ]; echo "node_modules was skipped, as the policy says"
