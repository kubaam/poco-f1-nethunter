export STEPPATH="$HK_WORK/step"
openssl rand -hex 16 > "$HK_WORK/pw"
step ca init --deployment-type standalone --name "Demo CA" --dns 127.0.0.1 --address 127.0.0.1:19443 \
  --provisioner demo --password-file "$HK_WORK/pw" >/dev/null 2>&1
step-ca "$STEPPATH/config/ca.json" --password-file "$HK_WORK/pw" >"$HK_WORK/ca.log" 2>&1 &
wait_for step ca health
say "A new service swaps a one-time token for a 10 minute certificate"
token="$(step ca token app.internal --provisioner demo --password-file "$HK_WORK/pw" 2>/dev/null)"
step ca certificate app.internal "$HK_WORK/app.crt" "$HK_WORK/app.key" --token "$token" --not-after 10m >/dev/null 2>&1
step certificate inspect --short "$HK_WORK/app.crt"
step certificate verify "$HK_WORK/app.crt" --roots "$STEPPATH/certs/root_ca.crt"
refuses step ca certificate app.internal "$HK_WORK/x.crt" "$HK_WORK/x.key" --token "$token" --force
say "Using the same token twice was refused"
