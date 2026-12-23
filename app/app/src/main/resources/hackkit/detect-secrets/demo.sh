cd "$HK_WORK"; git init -q -b main repo; cd repo
echo 'password = "old-fictional-value-1"' > legacy.py; git add .
detect-secrets scan > .secrets.baseline
say "Known findings stored in the baseline (only hashes, no values)"
jq '.results | map_values(length)' .secrets.baseline
detect-secrets-hook --baseline .secrets.baseline legacy.py
say "The old finding does not block. A new one does"
echo 'api_key = "new-fictional-value-2"' > new.py; git add .
refuses detect-secrets-hook --baseline .secrets.baseline new.py
cat "$HK_WORK/refused.log"
