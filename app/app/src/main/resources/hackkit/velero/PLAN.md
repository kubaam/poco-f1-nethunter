# Recovery plan for the namespace "shop"
- Cluster objects (deployments, services, config) come from the backup file.
- Volume data comes from snapshots or file system backup. Check both separately.
- Rehearsal every quarter: restore into `shop-test`, start the app, compare record counts, delete `shop-test`.
