cd "$HK_WORK"
say "The gate pauses a release that uses a tag"
if bash "$HK_DIR/release-gate.sh" registry.example.com/shop:latest; then exit 1; fi
say "Signing a fictional release file with a practice key"
COSIGN_PASSWORD="$(openssl rand -hex 16)"; export COSIGN_PASSWORD
cosign generate-key-pair >/dev/null 2>&1
echo "shop 1.0" > release.txt
cosign signing-config create > offline.json
cosign sign-blob --yes --key cosign.key --signing-config offline.json --bundle release.sigstore.json release.txt >/dev/null 2>&1
cosign verify-blob --key cosign.pub --bundle release.sigstore.json --insecure-ignore-tlog=true release.txt 2>&1 | tail -n 1
echo "changed" >> release.txt
refuses cosign verify-blob --key cosign.pub --bundle release.sigstore.json --insecure-ignore-tlog=true release.txt
echo "Changed file: refused"
