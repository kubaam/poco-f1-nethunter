pg_start 55431
say "Starting a private ZITADEL, this takes a minute"
export ZITADEL_DATABASE_POSTGRES_HOST="$PGHOST" ZITADEL_DATABASE_POSTGRES_PORT="$PGPORT" ZITADEL_DATABASE_POSTGRES_DATABASE=zitadel \
  ZITADEL_DATABASE_POSTGRES_USER_USERNAME=zitadel ZITADEL_DATABASE_POSTGRES_USER_PASSWORD=demo ZITADEL_DATABASE_POSTGRES_USER_SSL_MODE=disable \
  ZITADEL_DATABASE_POSTGRES_ADMIN_USERNAME=postgres ZITADEL_DATABASE_POSTGRES_ADMIN_SSL_MODE=disable \
  ZITADEL_EXTERNALSECURE=false ZITADEL_EXTERNALDOMAIN=localhost ZITADEL_EXTERNALPORT=18092 ZITADEL_PORT=18092 ZITADEL_TLS_ENABLED=false \
  ZITADEL_FIRSTINSTANCE_PATPATH="$HK_WORK/admin.pat" ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_USERNAME=setup \
  ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_NAME=setup ZITADEL_FIRSTINSTANCE_ORG_MACHINE_PAT_EXPIRATIONDATE=2099-01-01T00:00:00Z
zitadel start-from-init --masterkey "$(openssl rand -hex 16)" >"$HK_WORK/zitadel.log" 2>&1 &
api=http://localhost:18092
for _ in 1 2 3 4; do if wait_for curl -fs "$api/debug/ready" 2>/dev/null; then break; fi; done
token="$(cat "$HK_WORK/admin.pat")"
call() { local t="$1" org="$2" path="$3" body="$4"; curl -s -X POST "$api$path" -H "Authorization: Bearer $t" -H "x-zitadel-orgid: $org" -H 'Content-Type: application/json' -d "$body"; }
new_org() { call "$token" "" /management/v1/orgs "{\"name\":\"$1\"}" | jq -re .id; }
new_admin() {
  local id; id="$(call "$token" "$1" /management/v1/users/machine "{\"userName\":\"$2\",\"name\":\"$2\"}" | jq -re .userId)"
  call "$token" "$1" /management/v1/orgs/me/members "{\"userId\":\"$id\",\"roles\":[\"ORG_OWNER\"]}" >/dev/null
  call "$token" "$1" "/management/v1/users/$id/pats" '{"expirationDate":"2099-01-01T00:00:00Z"}' | jq -re .token
}
# The API accepts calls a moment after the health check turns green.
wait_for sh -c "curl -s -X POST $api/management/v1/orgs/me/domains/_search -H 'Authorization: Bearer $token' -d '{}' | jq -e .details"
north="$(new_org North)"; south="$(new_org South)"; ana="$(new_admin "$north" ana)"
sleep 3
add_user() { call "$1" "$2" /management/v1/users/machine '{"userName":"helper","name":"helper"}'; }
say "Ana is admin of North only"
add_user "$ana" "$north" | jq -e .userId >/dev/null; echo "North: user created"
if add_user "$ana" "$south" | jq -e .userId >/dev/null; then echo "Ana reached South" >&2; exit 1; fi
echo "South: refused"
