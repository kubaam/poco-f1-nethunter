say "The public log right now (read only, nothing is uploaded)"
rekor-cli loginfo --store_tree_state=false | head -n 4
say "Reading one public record"
rekor-cli get --log-index 100000 --format json | jq '{LogIndex, UUID, time: (.IntegratedTime | todate), kind: (.Body | keys[0])}'
