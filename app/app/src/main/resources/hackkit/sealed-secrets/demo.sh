say "Creating a practice certificate (your cluster has its own)"
openssl req -x509 -newkey rsa:4096 -nodes -days 1 -subj "/CN=sealed-secret-demo" -keyout "$HK_WORK/tls.key" -out "$HK_WORK/cert.pem" 2>/dev/null
kubeseal --cert "$HK_WORK/cert.pem" --scope namespace-wide --format yaml < secret.example.yaml > "$HK_WORK/sealed.yaml"
cut -c1-90 "$HK_WORK/sealed.yaml"
if grep -q fictional-value "$HK_WORK/sealed.yaml"; then exit 1; fi
kube_check "$HK_WORK/sealed.yaml"
say "Opening it again with the private key, like the controller does"
kubeseal --recovery-unseal --recovery-private-key "$HK_WORK/tls.key" < "$HK_WORK/sealed.yaml" | jq -r '.data.API_KEY' | base64 -d | grep -x fictional-value
