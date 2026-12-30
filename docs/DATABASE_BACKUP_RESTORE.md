# RK-ARES PostgreSQL Backup & Restore Guide

## Safe Backup (Windows PowerShell)
```powershell
# Replace credentials via PGPASSWORD or .pgpass — never commit passwords
$ts = Get-Date -Format "yyyyMMdd_HHmmss"
pg_dump -h 127.0.0.1 -p 5432 -U rk_ares_app -F c -f "rk_ares_backup_$ts.dump" rk_ares
```

## Safe Restore Test (Disposable Database Only)
**Never overwrite the main `rk_ares` database during routine restore testing.**
```powershell
createdb -h 127.0.0.1 -p 5432 -U rk_ares_app rk_ares_restore_test
pg_restore -h 127.0.0.1 -p 5432 -U rk_ares_app -d rk_ares_restore_test "rk_ares_backup_YYYYMMDD_HHMMSS.dump"
# Verify row counts and Alembic revision on rk_ares_restore_test
```

## Production Retention Recommendations
- Automate encrypted daily backups with off-host storage.
- Retain at least 30 days of point-in-time recovery archives.
- Test restoration into a disposable database monthly.
