export DEMO_DB="$HK_WORK/app.db" DEMO_REPLICA="$HK_WORK/replica"
sqlite3 "$DEMO_DB" "PRAGMA journal_mode=WAL; CREATE TABLE notes(text); INSERT INTO notes VALUES('first');" >/dev/null
litestream replicate -config litestream.yml >"$HK_WORK/litestream.log" 2>&1 &
sleep 4; sqlite3 "$DEMO_DB" "INSERT INTO notes VALUES('second');"; sleep 5
say "Restoring to a separate file"
litestream restore -o "$HK_WORK/restored.db" "file://$DEMO_REPLICA" >"$HK_WORK/restore.log" 2>&1
sqlite3 "$HK_WORK/restored.db" "PRAGMA integrity_check; SELECT text FROM notes;" | tee "$HK_WORK/out"
grep -qx second "$HK_WORK/out"
