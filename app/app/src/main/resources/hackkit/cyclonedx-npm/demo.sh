mkdir "$HK_WORK/shop"; cd "$HK_WORK/shop"
echo '{"name":"shop","version":"1.0.0","private":true,"dependencies":{"ms":"2.1.3"},"devDependencies":{"semver":"7.6.3"}}' > package.json
npm install --ignore-scripts --no-audit --no-fund --loglevel=error >/dev/null
cyclonedx-npm --omit dev --output-reproducible --output-file sbom.cdx.json
say "Production packages only"
jq -r '.components[] | "\(.name) \(.version)"' sbom.cdx.json | tee list; [ "$(cat list)" = "ms 2.1.3" ]
