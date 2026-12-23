#!/usr/bin/env bash
# Creates two organizations and proves that the admin of one cannot touch the other. Started by demo.sh.
set -euo pipefail
ip link set lo up
ip addr add 10.0.0.1/32 dev lo # ZITADEL takes its machine number from a private address
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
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
