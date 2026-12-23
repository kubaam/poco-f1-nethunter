(cd src && exec dex serve ../config.yaml) >"$HK_WORK/dex.log" 2>&1 &
base=http://127.0.0.1:15556/dex
wait_for curl -fs "$base/.well-known/openid-configuration"
say "Signing in as the practice person"
back="$(curl -s -L --max-redirs 5 -o /dev/null -w '%{url_effective}' "$base/auth/directory?client_id=intranet&response_type=code&scope=openid+groups+email&state=demo&redirect_uri=http://127.0.0.1:15555/callback" || true)"
code="$(sed -n 's/.*[?&]code=\([^&]*\).*/\1/p' <<<"$back")"
curl -s "$base/token" -d grant_type=authorization_code -d client_id=intranet -d "code=$code" -d redirect_uri=http://127.0.0.1:15555/callback |
  jq -re .id_token | cut -d. -f2 | tr '_-' '/+' | { base64 -d 2>/dev/null || true; } | tee "$HK_WORK/claims.json" | jq '{email, groups}'
jq -e '.groups | length > 0' "$HK_WORK/claims.json" >/dev/null
