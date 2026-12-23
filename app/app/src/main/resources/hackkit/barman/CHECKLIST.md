# Every morning, for both servers (db1, db2)
| Check | Command | Good |
|---|---|---|
| Backup age | `barman check db1` | younger than 26 h |
| WAL without gaps | `barman check db1` | "WAL archive: OK" |
| Free space | `df -h /var/lib/barman` | more than 25 % free |
| Last test restore | your own note | younger than 30 days |
