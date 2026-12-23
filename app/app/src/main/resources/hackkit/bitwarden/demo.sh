export BITWARDENCLI_APPDATA_DIR="$HK_WORK/bw" NODE_NO_WARNINGS=1
say "A strong passphrase, made on this phone. Nothing is saved or sent"
bw generate --passphrase --words 5 --separator - 
say "Vault status (log in yourself with: bw login)"
bw status | jq -e '.status == "unauthenticated"' >/dev/null; echo "Not logged in, as expected"
