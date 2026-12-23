export WALG_FILE_PREFIX="$HK_WORK/archive"
mkdir "$HK_WORK/archive"; cp "$HK_BIN/wal-g" "$HK_WORK/"
pg_start 55433
printf '%s\n' "archive_mode=on" "archive_command='WALG_FILE_PREFIX=$WALG_FILE_PREFIX $HK_WORK/wal-g wal-push %p'" >> "$PGDATA/postgresql.conf"
as_pg "$PGBIN/pg_ctl" -D "$PGDATA" -l "$HK_WORK/pg.log" -w restart >/dev/null
psql -qc "CREATE TABLE orders AS SELECT generate_series(1,100) AS id"
as_pg "$HK_WORK/wal-g" backup-push "$PGDATA" >"$HK_WORK/push.log" 2>&1
say "Base backup"; as_pg "$HK_WORK/wal-g" backup-list 2>/dev/null
psql -qc "INSERT INTO orders VALUES (101)"; sleep 1; target="$(psql -Atc 'SELECT now()')"; sleep 1
psql -qc "DELETE FROM orders"; psql -Atqc "SELECT pg_switch_wal()" >/dev/null
wait_for sh -c "[ \"\$(psql -Atc 'SELECT last_archived_wal IS NOT NULL AND last_archived_time > now() - interval '\"'30 s'\"' FROM pg_stat_archiver')\" = t ]"
as_pg "$PGBIN/pg_ctl" -D "$PGDATA" -m fast -w stop >/dev/null; find "$PGDATA" -mindepth 1 -delete
say "Everything was deleted. Going back to $target"
as_pg "$HK_WORK/wal-g" backup-fetch "$PGDATA" LATEST >"$HK_WORK/fetch.log" 2>&1
printf '%s\n' "restore_command='WALG_FILE_PREFIX=$WALG_FILE_PREFIX $HK_WORK/wal-g wal-fetch %f %p'" "recovery_target_time='$target'" "recovery_target_action='promote'" >> "$PGDATA/postgresql.conf"
as_pg touch "$PGDATA/recovery.signal"
as_pg "$PGBIN/pg_ctl" -D "$PGDATA" -l "$HK_WORK/pg.log" -w start >/dev/null
echo "Orders after recovery: $(psql -Atc 'SELECT count(*) FROM orders' | grep -x 101)"
