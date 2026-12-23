for part in requirements requirements-dev; do
  cyclonedx-py requirements "$part.txt" --output-format JSON --output-file "$HK_WORK/$part.cdx.json" 2>/dev/null
  say "$part"; jq -re '.components[] | "\(.name) \(.version) \(.purl)"' "$HK_WORK/$part.cdx.json"
done
