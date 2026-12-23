openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout work/server.key -out work/server.crt 2>/dev/null
PEBBLE_VA_ALWAYS_VALID=1 PEBBLE_VA_NOSLEEP=1 pebble -config pebble.json >"$HK_WORK/pebble.log" 2>&1 &
wait_for curl -fsk https://127.0.0.1:24100/dir
export LEGO_CA_CERTIFICATES="$HK_WORK/server.crt" STATE="$HK_WORK/state" HTTP_ADDR=127.0.0.1:25102
say "Certificate from a local practice issuer"
ACME_SERVER=https://127.0.0.1:24100/dir bash renew.sh 2>&1 | tail -n 3
say "Now the issuer is unreachable: no reload, one alert"
if ACME_SERVER=https://127.0.0.1:1/dir STATE="$HK_WORK/other" bash renew.sh >"$HK_WORK/fail.log" 2>&1; then exit 1; fi
grep ALERT "$HK_WORK/fail.log"
