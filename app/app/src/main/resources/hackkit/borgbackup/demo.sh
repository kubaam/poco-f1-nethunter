export BORG_REPO="$HK_WORK/repo" BORG_BASE_DIR="$HK_WORK" BORG_PASSPHRASE
BORG_PASSPHRASE="$(openssl rand -hex 16)"
mkdir "$HK_WORK/photos"; head -c 3000000 /dev/urandom > "$HK_WORK/photos/beach.jpg"
for i in 1 2 3; do cp "$HK_WORK/photos/beach.jpg" "$HK_WORK/photos/copy$i.jpg"; done
bash photos.sh "$HK_WORK/photos" 2>&1 | grep -E 'Original|This archive|Deduplicated'
say "Four identical 3 MB photos are stored once"
[ "$(du -sm "$BORG_REPO" | cut -f1)" -le 5 ]
borg check --verify-data; mkdir "$HK_WORK/restore"; cd "$HK_WORK/restore"
borg extract "::$(borg list --last 1 --format '{archive}')"; cmp beach.jpg ../photos/beach.jpg && echo "Restored photo is identical"
