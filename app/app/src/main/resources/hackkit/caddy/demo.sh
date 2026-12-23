export CADDY_DATA="$HK_WORK/data" HOME="$HK_WORK"
caddy validate --config Caddyfile 2>&1 | tail -n 1
mkdir "$HK_WORK/app"; echo "Hello from the fictional app" > "$HK_WORK/app/index.html"
python3 -m http.server 18081 --bind 127.0.0.1 --directory "$HK_WORK/app" >/dev/null 2>&1 &
caddy run --config Caddyfile >"$HK_WORK/caddy.log" 2>&1 &
root="$CADDY_DATA/pki/authorities/local/root.crt"
wait_for curl -fs --cacert "$root" https://localhost:18443
say "The app now answers over HTTPS with a checked certificate"
curl -fsv --cacert "$root" https://localhost:18443 2>&1 | grep -E 'SSL connection|Hello'
say "Rollback: keep the previous Caddyfile and run 'caddy reload' with it"
