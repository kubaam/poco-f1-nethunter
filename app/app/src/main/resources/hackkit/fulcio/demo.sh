say "The certificates that Sigstore's public Fulcio uses to sign"
curl -fsS https://fulcio.sigstore.dev/api/v2/trustBundle | jq -re '.chains[].certificates[]' > "$HK_WORK/chain.pem"
openssl crl2pkcs7 -nocrl -certfile "$HK_WORK/chain.pem" | openssl pkcs7 -print_certs -noout | grep subject
say "Identity providers it accepts"
curl -fsS https://fulcio.sigstore.dev/api/v2/configuration | jq -re '.issuers[] | .issuerUrl // .wildcardIssuerUrl' | head -n 8
