pg_start 55435
psql -qc "CREATE DATABASE demo"; psql -d demo -qc "CREATE TABLE orders AS SELECT generate_series(1,100) AS id"
say "Dump, compress and import into a disposable database (what the container does every night, plus the test)"
pg_dump -d demo | gzip > "$HK_WORK/demo-latest.sql.gz"
psql -qc "CREATE DATABASE restore_test"
gunzip -c "$HK_WORK/demo-latest.sql.gz" | psql -q -v ON_ERROR_STOP=1 -d restore_test >/dev/null
echo "Rows in the restored copy: $(psql -d restore_test -Atc 'SELECT count(*) FROM orders' | grep -x 100)"
psql -qc "DROP DATABASE restore_test"
