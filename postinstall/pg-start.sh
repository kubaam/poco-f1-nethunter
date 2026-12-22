#!/bin/bash
# Start the PostgreSQL cluster inside the Kali chroot and init the Metasploit DB.
set -uo pipefail
mkdir -p /run/postgresql /var/run/postgresql
chown -R postgres:postgres /run/postgresql 2>/dev/null || true
V=$(ls /etc/postgresql 2>/dev/null | head -1)
echo "pg version: ${V:-none}"
if [ -z "$V" ]; then echo "postgresql not installed"; exit 1; fi
# Create the main cluster if setup never did (chroot had no running init).
[ -d "/var/lib/postgresql/$V/main" ] || pg_createcluster "$V" main 2>&1 | tail -3
pg_ctlcluster "$V" main start 2>&1 | tail -3 || true
sleep 2
su postgres -c "psql -tAc 'select version()'" 2>&1 | head -1
msfdb init 2>&1 | tail -4
echo "pg-start done"
