export RESTIC_CACHE_DIR="$HK_WORK/cache" RESTIC_PASSWORD; RESTIC_PASSWORD="$(openssl rand -hex 16)"; pass="$(openssl rand -hex 16)"
echo "phone:{SHA}$(printf %s "$pass" | openssl dgst -sha1 -binary | base64)" > "$HK_WORK/.htpasswd"
rest-server --path "$HK_WORK" --listen 127.0.0.1:18100 --private-repos --append-only >"$HK_WORK/server.log" 2>&1 &
wait_for curl -s http://127.0.0.1:18100/
export RESTIC_REPOSITORY="rest:http://phone:$pass@127.0.0.1:18100/phone"
restic init >/dev/null; restic backup SETUP.md | tail -n 1
say "A stolen phone tries to delete the backup"
restic forget --keep-last 1 --prune latest >"$HK_WORK/forget.log" 2>&1 || true
refuses restic forget latest --unsafe-allow-remove-all
[ "$(restic snapshots --json | jq length)" = 1 ]; echo "Refused, the snapshot is still there"
say "It also cannot see another device's folder"
RESTIC_REPOSITORY="rest:http://phone:$pass@127.0.0.1:18100/laptop" refuses restic init; echo "Refused"
