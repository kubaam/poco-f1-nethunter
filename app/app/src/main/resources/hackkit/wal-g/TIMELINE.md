# Going back in time
```
02:00 base backup ---- WAL 01 ---- WAL 02 ---- WAL 03 ---- 14:20 bad delete
                                               ^ target: 14:19
```
- Write down before you start: target time with time zone, who decided, which base backup.
- Missing segment: you can only reach the moment before the gap. Do not delete it from the plan, choose the earlier target and record the lost minutes.
- `wal-g wal-verify integrity` finds gaps before you need the backup.
