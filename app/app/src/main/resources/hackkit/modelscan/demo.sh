mkdir -p "$HK_WORK/inbox"
python make_samples.py "$HK_WORK/inbox"
say "Scanning three files: clean, flagged and unsupported"
for f in "$HK_WORK"/inbox/*; do bash intake.sh "$f" "$HK_WORK"; done
[ -f "$HK_WORK/approved/clean.pkl" ]
[ -f "$HK_WORK/quarantine/flagged.pkl" ]
[ -f "$HK_WORK/manual-review/notes.xyz" ]
