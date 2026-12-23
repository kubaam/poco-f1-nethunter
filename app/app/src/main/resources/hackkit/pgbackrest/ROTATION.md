# Goal: lose at most 5 minutes, be back within 1 hour
- Sunday full, other days incremental, keep 2 full backups.
- WAL: `archive_timeout = 300` closes a segment at least every 5 minutes. Every segment since the oldest full backup must exist.
- Rehearse monthly on a separate machine: restore, start, run a known query, write down how long it took.
