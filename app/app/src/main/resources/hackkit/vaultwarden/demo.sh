mkdir -p "$HK_WORK/vw-data/attachments"
sqlite3 "$HK_WORK/vw-data/db.sqlite3" "CREATE TABLE demo(name TEXT); INSERT INTO demo VALUES('fake entry');"
say "Backing up a fake vault, then losing it"
copy="$(bash backup.sh "$HK_WORK/vw-data" "$HK_WORK/backups")"
rm -r "$HK_WORK/vw-data"; cp -a "$copy" "$HK_WORK/vw-data"
sqlite3 "$HK_WORK/vw-data/db.sqlite3" 'SELECT name FROM demo;' | grep -x 'fake entry'
echo "Restore rehearsal passed"
