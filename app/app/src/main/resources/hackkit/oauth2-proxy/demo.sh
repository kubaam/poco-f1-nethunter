OAUTH2_PROXY_CLIENT_SECRET=placeholder
OAUTH2_PROXY_COOKIE_SECRET="$(openssl rand -base64 32 | tr -- '+/' '-_')"
export OAUTH2_PROXY_CLIENT_SECRET OAUTH2_PROXY_COOKIE_SECRET
oauth2-proxy --config oauth2-proxy.cfg --config-test && echo "Configuration is valid"
say "Starting it with a practice login address: a visitor without a session"
sed -e 's|^provider.*|provider = "github"|' -e '/^oidc_issuer_url/d' -e '/^allowed_groups/d' oauth2-proxy.cfg > "$HK_WORK/try.cfg"
oauth2-proxy --config "$HK_WORK/try.cfg" >"$HK_WORK/proxy.log" 2>&1 &
wait_for curl -fs http://127.0.0.1:14180/ping
code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:14180/)"
echo "Dashboard without login: HTTP $code"; [ "$code" = 403 ]
