pg_start 55434
mkdir "$HK_WORK/barman"
cat > "$HK_WORK/barman.conf" <<CONF
[barman]
barman_user = postgres
barman_home = $HK_WORK/barman
barman_lock_directory = $HK_WORK/barman
log_file = $HK_WORK/barman.log
[db1]
description = Practice server
conninfo = host=$PGHOST port=$PGPORT user=postgres dbname=postgres
streaming_conninfo = host=$PGHOST port=$PGPORT user=postgres
backup_method = postgres
streaming_archiver = on
slot_name = barman
create_slot = auto
path_prefix = $PGBIN
last_backup_maximum_age = 1 DAY
CONF
chown -R postgres "$HK_WORK"
bar() { as_pg barman -c "$HK_WORK/barman.conf" "$@"; }
psql -qc "CREATE TABLE orders AS SELECT generate_series(1,100) AS id"
bar receive-wal --create-slot db1 >/dev/null 2>&1 || true
bar receive-wal db1 >"$HK_WORK/receive.log" 2>&1 &
sleep 3
bar switch-wal --force --archive --archive-timeout 60 db1 >/dev/null 2>&1
bar backup --wait db1 | tail -n 2
say "Health check"; bar check db1 | grep -E 'PostgreSQL:|maximum age|WAL archive|backup maximum|Server' || true
say "Test restore into a separate folder"
bar restore db1 latest "$HK_WORK/restore" >/dev/null 2>&1; as_pg test -f "$HK_WORK/restore/PG_VERSION" && echo "Restore is complete"
