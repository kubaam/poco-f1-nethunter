say "Checking dependabot.yml against the official schema"
check-jsonschema --builtin-schema vendor.dependabot dependabot.yml
sed 's/interval: weekly }/interval: sometimes }/' dependabot.yml > "$HK_WORK/typo.yml"
refuses check-jsonschema --builtin-schema vendor.dependabot "$HK_WORK/typo.yml"
echo "A typo in the schedule: found"
