export DSN="sqlite://$HK_WORK/db.sqlite?_fk=true" LOG_LEVEL=error SECRETS_DEFAULT SECRETS_COOKIE SECRETS_CIPHER
SECRETS_DEFAULT="$(openssl rand -hex 16)" SECRETS_COOKIE="$(openssl rand -hex 16)" SECRETS_CIPHER="$(openssl rand -hex 16)"
kratos migrate sql up -e -y >"$HK_WORK/migrate.log" 2>&1
kratos serve -c kratos.yml --dev >"$HK_WORK/kratos.log" 2>&1 &
base=http://127.0.0.1:14433
wait_for curl -fs "$base/health/ready"
submit() { curl -s -X POST "$1" -H 'Content-Type: application/json' -H 'Accept: application/json' -d "$2"; }
flow() { curl -fs "$base/self-service/$1/api" | jq -re .ui.action; }
say "Registering a fictional person"
submit "$(flow registration)" "{\"method\":\"password\",\"password\":\"$(openssl rand -hex 12)\",\"traits\":{\"email\":\"robin@example.com\"}}" |
  jq -e '{email: .identity.traits.email, signed_in: (.session_token != null)}'
say "Recovery answers the same for a known and an unknown address"
for mail in robin@example.com nobody@example.com; do
  submit "$(flow recovery)" "{\"method\":\"code\",\"email\":\"$mail\"}" | jq -re '.ui.messages[0].text' | tee -a "$HK_WORK/answers"
done
[ "$(sort -u "$HK_WORK/answers" | wc -l)" = 1 ]
