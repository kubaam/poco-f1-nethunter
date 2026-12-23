#!/usr/bin/env bash
# Renewal job, run once a day. It reloads the web server only when the new certificate is valid.
# Going live: set ACME_SERVER to your issuer, start with its staging address.
set -euo pipefail
: "${ACME_SERVER:=https://acme-staging-v02.api.letsencrypt.org/directory}" "${DOMAIN:=shop.example.com}"
: "${EMAIL:=demo@example.com}" "${STATE:=./lego-state}" "${HTTP_ADDR:=:80}"
: "${RELOAD:=echo reload the web server here}" "${NOTIFY:=echo ALERT: renewal failed for}"
if ! lego run --server "$ACME_SERVER" --accept-tos --email "$EMAIL" --path "$STATE" \
  --domains "$DOMAIN" --http --http.address "$HTTP_ADDR"; then
  $NOTIFY "$DOMAIN"
  exit 1
fi
openssl x509 -in "$STATE/certificates/$DOMAIN.crt" -noout -checkend 604800
$RELOAD
