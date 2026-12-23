pg_start 55432
printf '%s\n' "[global]" "repo1-path=$HK_WORK/repo" "repo1-retention-full=2" "log-path=$HK_WORK" "lock-path=$HK_WORK/lock" "spool-path=$HK_WORK/spool" "start-fast=y" "[demo]" \
  "pg1-path=$PGDATA" "pg1-port=$PGPORT" "pg1-socket-path=$PGHOST" > "$HK_WORK/pgbackrest.conf"
br() { as_pg pgbackrest --config="$HK_WORK/pgbackrest.conf" --stanza=demo --log-level-console=warn "$@"; }
printf '%s\n' "archive_mode=on" "archive_command='pgbackrest --config=$HK_WORK/pgbackrest.conf --stanza=demo archive-push %p'" >> "$PGDATA/postgresql.conf"
as_pg "$PGBIN/pg_ctl" -D "$PGDATA" -l "$HK_WORK/pg.log" -w restart >/dev/null
br stanza-create; br --type=full backup
psql -qc "CREATE TABLE orders AS SELECT generate_series(1,100) AS id"
br --type=incr backup
say "Backups"; br info | grep -E 'backup:|status'
say "Losing the database, then restoring it"
as_pg "$PGBIN/pg_ctl" -D "$PGDATA" -m fast -w stop >/dev/null; find "$PGDATA" -mindepth 1 -delete
br restore
as_pg "$PGBIN/pg_ctl" -D "$PGDATA" -l "$HK_WORK/pg.log" -w start >/dev/null
echo "Orders after restore: $(psql -Atc 'SELECT count(*) FROM orders' | grep -x 100)"
