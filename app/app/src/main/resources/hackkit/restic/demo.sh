export RESTIC_REPOSITORY="$HK_WORK/repo" RESTIC_PASSWORD_FILE="$HK_WORK/pw" RESTIC_CACHE_DIR="$HK_WORK/cache"
openssl rand -hex 24 > "$RESTIC_PASSWORD_FILE"
mkdir "$HK_WORK/app"; echo "fictional data" > "$HK_WORK/app/notes.txt"
bash backup.sh "$HK_WORK/app" | tail -n 3
say "Restore drill into an empty folder"
restic restore latest --target "$HK_WORK/restore" >/dev/null
diff -r "$HK_WORK/app" "$HK_WORK/restore$HK_WORK/app" && echo "Restored files are identical"
