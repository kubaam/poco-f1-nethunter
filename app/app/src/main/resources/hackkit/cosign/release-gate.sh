#!/usr/bin/env bash
# Release gate. Usage: bash release-gate.sh registry.example.com/shop@sha256:<digest>
# Exit code 0 = release, anything else = pause and ask a person.
set -euo pipefail
image="${1:?image with digest}"
if [[ ! "$image" =~ @sha256:[0-9a-f]{64}$ ]]; then
  echo "PAUSE: use the image digest, a tag can be moved to other content"
  exit 1
fi
if cosign verify "$image" \
  --certificate-oidc-issuer "${ISSUER:-https://token.actions.githubusercontent.com}" \
  --certificate-identity "${IDENTITY:-https://github.com/example/shop/.github/workflows/release.yml@refs/heads/main}" >/dev/null; then
  echo "RELEASE: digest, issuer and identity match"
else
  echo "PAUSE: signature missing or signed by someone else"
  exit 1
fi
