say "A risky workflow"
refuses zizmor --offline --no-progress --color never risky.yml
grep -E '^(error|warning)' "$HK_WORK/refused.log" | sort | uniq -c
say "The fixed workflow"
zizmor --offline --no-progress --color never fixed.yml
