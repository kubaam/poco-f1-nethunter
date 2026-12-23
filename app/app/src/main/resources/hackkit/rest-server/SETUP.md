# Backup server for several devices
- `rest-server --path /srv/restic --private-repos --append-only --tls`
- Each client has its own user and may only reach the folder with the same name.
- Append-only: a stolen client can add backups but cannot delete old ones.
- The administrator runs `restic forget --prune` on the server itself, directly on the folder, on a fixed day.
