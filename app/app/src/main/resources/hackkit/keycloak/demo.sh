export JAVA_OPTS_KC_HEAP="-Xms64m -Xmx512m"
cp -a keycloak-26.8.4 "$HK_WORK/kc"; mkdir -p "$HK_WORK/kc/data/import"; cp realm.json "$HK_WORK/kc/data/import/"
say "Starting a private Keycloak, this takes two or three minutes on a phone"
"$HK_WORK/kc/bin/kc.sh" start-dev --import-realm --http-host=127.0.0.1 --http-port=18090 >"$HK_WORK/kc.log" 2>&1 &
base=http://127.0.0.1:18090/realms/demo
for _ in $(seq 1 12); do if wait_for curl -fs "$base" 2>/dev/null; then break; fi; done
curl -fs "$base/.well-known/openid-configuration" | jq '{issuer, authorization_endpoint, end_session_endpoint}'
login() { curl -s -o /dev/null -w '%{http_code}' "$base/protocol/openid-connect/auth?client_id=wiki&response_type=code&scope=openid&code_challenge=$(printf 'a%.0s' $(seq 43))&code_challenge_method=S256&redirect_uri=$1"; }
say "The right redirect shows the login page, any other address is refused"
[ "$(login https://wiki.example.com/callback)" = 200 ]; echo "wiki.example.com: login page"
[ "$(login https://other.example.net/callback)" = 400 ]; echo "other.example.net: refused"
