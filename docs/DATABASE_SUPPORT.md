# Database auditing

`blacktoad audit` inspects the security configuration of a live PostgreSQL, MySQL or SQLite database. It is **read-only** and reads **metadata only**.

```powershell
$env:BLACKTOAD_DATABASE_URL = "postgres://auditor:...@db.example.com/app"   # keeps the password out of shell history
blacktoad.exe audit --database postgres
blacktoad.exe audit --database mysql --url "mysql://auditor:...@db.example.com/app" --format json
blacktoad.exe audit --database sqlite --url .\app.db
```

## What it guarantees
- **Only fixed queries run.** Every query is a constant in the source. Nothing you type becomes SQL, and a test checks that each query is a `SELECT` or `SHOW` with no write keyword.
- **Sessions are read-only.** PostgreSQL checks run in `READ ONLY` transactions, MySQL sessions use `SET SESSION TRANSACTION READ ONLY`, and SQLite files are opened read-only with `query_only`. Statements have time limits.
- **No table data is read.** Only catalogs, settings, grants, routine definitions and table and column names. A test also confirms a SQLite file is byte-for-byte unchanged afterwards.
- **Nothing is changed or "fixed".** No privilege is granted or revoked and nothing is remediated.
- **Secrets are redacted** in all output, including driver error messages.

## Connection security
TLS is required and the server certificate is verified by default, using the operating system's trust store (so corporate CAs work).
- A server without TLS is refused unless you pass `--allow-plaintext`; the unencrypted session is then reported as **BT-DB-001**.
- A certificate that cannot be verified is refused unless you pass `--accept-invalid-certs`, which is shown as a warning in the report.
- For PostgreSQL an explicit `sslmode=` in the URL is honoured (for example `sslmode=disable` produces the BT-DB-001 finding).

## Use a read-only audit account
The audit warns (BT-DB-002) if its own account can write or administer. Create a dedicated account:

**PostgreSQL**
```sql
CREATE ROLE auditor LOGIN PASSWORD '...';
GRANT CONNECT ON DATABASE app TO auditor;
-- plus SELECT on the tables you want reviewed; no other attributes
```
**MySQL 8.0.20+**
```sql
CREATE USER 'auditor'@'%' IDENTIFIED BY '...';
GRANT SELECT ON app.* TO 'auditor'@'%';
GRANT SHOW_ROUTINE ON *.* TO 'auditor'@'%';   -- lets it read stored routine definitions
```

## Checks
Each check is listed in the report with what it read and how it ended: **passed**, **findings**, **partial**, **skipped**, or **not applicable**. A skipped or partial check (for example `mysql.user` cannot be read by a read-only account) makes the audit **incomplete (exit code 4)**, never clean.

| Rule | PostgreSQL | MySQL | SQLite |
|---|---|---|---|
| BT-DB-001 Unencrypted connection | `pg_stat_ssl` | `Ssl_cipher` status | not applicable (local file) |
| BT-DB-002 Audit account can write or administer | role attributes, writable tables | `SHOW GRANTS` | not applicable (no accounts) |
| BT-DB-003 Server does not enforce TLS | `ssl` setting | `have_ssl`, `require_secure_transport` | not applicable |
| BT-DB-004 Weak password storage | `password_encryption` | `default_authentication_plugin` (where present) | not applicable |
| BT-DB-005 Overly broad privileges | PUBLIC grants on tables and schemas | anonymous accounts, accounts with no password (needs read access to `mysql.user`) | not applicable |
| BT-DB-006 SECURITY DEFINER without `search_path` | `pg_proc` | not applicable | not applicable |
| BT-DB-007 Risky setting | `log_connections` | `local_infile`, `secure_file_priv` | schema objects calling `readfile`, `load_extension` and similar |
| BT-DB-008 Sensitive-looking column names | yes (names only) | yes (names only) | yes (names only) |
| BT-DB-009 File accessible to other users | not applicable | not applicable | Unix permission bits (not checked on Windows) |
| BT-SQL-003 Dynamic SQL in routines | PL/pgSQL function bodies | stored procedure and function bodies | not applicable |

Dynamic-SQL findings use the same rule as source scanning; the location is `target#schema.routine` and the line is relative to the routine's definition.

## Limits
- **Not checked:** `pg_hba.conf` (needs superuser), per-account `REQUIRE SSL`, column-level grants, row-level security policies, encryption at rest, backups, patch level, network exposure, and anything in the operating system. A clean audit is not a certificate of security.
- **Visibility depends on the account.** A read-only account sees less; BlackToad reports what it could not read instead of assuming it is fine.
- **SQLite** has no server, accounts or network layer, and most of its settings belong to the connection rather than the file, so its audit is small by nature.
- **Tested against** PostgreSQL 16 and MySQL 8.0. Other versions may hide some catalog data, which shows up as skipped checks. MariaDB is not tested.
- Sensitive-column detection looks at names and types only; it cannot tell whether values are stored safely.
