export DSN="sqlite://$HK_WORK/db.sqlite?_fk=true" LOG_LEVEL=error SECRETS_SYSTEM
SECRETS_SYSTEM="$(openssl rand -hex 16)"
export URLS_SELF_ISSUER=http://127.0.0.1:14444 URLS_LOGIN=http://127.0.0.1:13001/login URLS_CONSENT=http://127.0.0.1:13001/consent \
  SERVE_PUBLIC_PORT=14444 SERVE_PUBLIC_HOST=127.0.0.1 SERVE_ADMIN_PORT=14445 SERVE_ADMIN_HOST=127.0.0.1 OAUTH2_PKCE_ENFORCED_FOR_PUBLIC_CLIENTS=true
hydra migrate sql up -e -y >"$HK_WORK/migrate.log" 2>&1
hydra serve all --dev >"$HK_WORK/hydra.log" 2>&1 &
pub=http://127.0.0.1:14444 adm=http://127.0.0.1:14445/admin jar="$HK_WORK/cookies"
wait_for curl -fs "$pub/health/ready"
id="$(hydra create client --endpoint http://127.0.0.1:14445 --name "Calendar Reader" --token-endpoint-auth-method none \
  --grant-type authorization_code,refresh_token --response-type code --scope calendar.read,offline_access \
  --redirect-uri http://127.0.0.1:13001/callback --format json | jq -re .client_id)"
verifier="$(openssl rand -hex 32)"
challenge="$(printf %s "$verifier" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')"
ask="$pub/oauth2/auth?client_id=$id&response_type=code&scope=calendar.read&state=demo-state-1&redirect_uri=http://127.0.0.1:13001/callback"
hop() { curl -s -c "$jar" -b "$jar" -o /dev/null -w '%{redirect_url}' "$1"; }
param() { sed -n "s/.*[?&]$1=\([^&]*\).*/\1/p"; }
accept() { curl -s -X PUT "$adm/oauth2/auth/requests/$1/accept?$1_challenge=$2" -H 'Content-Type: application/json' -d "$3" | jq -re .redirect_to; }
sign_in() { # follows login and consent like a browser, prints the address the app gets back
  local next; rm -f "$jar"
  next="$(accept login "$(hop "$1" | param login_challenge)" '{"subject":"robin"}')"
  next="$(accept consent "$(hop "$next" | param consent_challenge)" '{"grant_scope":["calendar.read"]}')"
  hop "$next"
}
say "Without PKCE the request is refused"
sign_in "$ask" | param error | grep -x invalid_request
say "With PKCE: login, consent, code, token"
code="$(sign_in "$ask&code_challenge=$challenge&code_challenge_method=S256" | param code)"
curl -s "$pub/oauth2/token" -d grant_type=authorization_code -d "client_id=$id" -d "code=$code" -d "code_verifier=$verifier" \
  -d redirect_uri=http://127.0.0.1:13001/callback | jq -e '{scope, token_type, expires_in}'
