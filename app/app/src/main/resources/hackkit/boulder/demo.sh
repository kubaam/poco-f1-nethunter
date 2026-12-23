openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout work/server.key -out work/server.crt 2>/dev/null
PEBBLE_VA_ALWAYS_VALID=1 PEBBLE_VA_NOSLEEP=1 pebble -config pebble.json >"$HK_WORK/pebble.log" 2>&1 &
wait_for curl -fsk https://127.0.0.1:24000/dir
say "The directory: every address an ACME client needs"
curl -fsk https://127.0.0.1:24000/dir | jq .
say "Ordering a practice certificate"
LEGO_CA_CERTIFICATES=work/server.crt lego run --server https://127.0.0.1:24000/dir --accept-tos --email demo@example.com \
  --path work/lego --domains shop.example.com --http --http.address 127.0.0.1:25002 2>&1 | tail -n 5
say "What the test CA recorded"
grep -iE 'account|order|authz|issued' "$HK_WORK/pebble.log" | cut -c1-140 | head -n 12
find work/lego -name '*.crt' | grep -q .
