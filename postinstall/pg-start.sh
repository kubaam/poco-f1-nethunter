#!/usr/bin/env bash
# Start PostgreSQL inside the Kali chroot cleanly for local assessment telemetry.
set -uo pipefail
mkdir -p /run/postgresql /var/run/postgresql
chown -R postgres:postgres /run/postgresql 2>/dev/null || true
V="$(find /etc/postgresql -maxdepth 1 -mindepth 1 -printf '%f\n' 2>/dev/null | head -n 1 || true)"
echo "pg version: ${V:-none}"
if [ -z "$V" ]; then
  echo "postgresql not installed"
  exit 1
fi
[ -d "/var/lib/postgresql/$V/main" ] || pg_createcluster "$V" main 2>&1 | tail -n 3
pg_ctlcluster "$V" main start 2>&1 | tail -n 3 || true
sleep 1
su postgres -c "psql -tAc 'select version()'" 2>&1 | head -n 1
echo "pg-start done"
