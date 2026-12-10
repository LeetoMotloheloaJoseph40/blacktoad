# BlackToad

**Inspect. Analyse. Secure.** A local-first SQL security auditor, built as a native Windows command-line application in Rust.

> **Status: pre-release, Milestone 2.** The CLI and the SQL parser (PostgreSQL, MySQL, SQLite) work. Security rules, Python analysis and database auditing are **not implemented yet**. BlackToad will not report "no findings" for anything it has not analysed: `scan` parses SQL files and reports parse results, then exits with code 3 until the rule engine lands (Milestone 3).

## What works today

| Command | State |
|---|---|
| `blacktoad version` | Working |
| `blacktoad rules list [--format json]` | Working (catalogue of BT-SQL-001 to 010; all currently `planned`) |
| `blacktoad scan --file F` / `--path DIR` | Discovers files, parses `.sql` files (explicit or detected dialect), reports statement counts and syntax diagnostics with file, line and column; Python files are listed as not analysed; exits 3 (no rules yet) |
| `blacktoad audit --database D --url U` | URL validation and secret redaction only; exits 3 (not implemented) |

Parsing notes: a file with diagnostics is reported as `INCOMPLETE`, never as safe. SQLParser-rs cannot distinguish invalid SQL from SQL it does not support (for example `PRAGMA`, `EXEC(...)` or `PREPARE ... FROM`), so both are reported the same way. Dialect detection is a heuristic: portable SQL is valid in all three dialects and the report lists every dialect that parsed cleanly. UTF-8 files (with or without a BOM) are supported; UTF-16 files are skipped with a clear reason.

Also working: colour output with automatic plain fallback (`--color auto|always|never`, honours `NO_COLOR`), structured errors, stable exit codes, and password redaction for URL, libpq and ODBC-style connection strings.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Analysis completed and reported findings (reserved) |
| 2 | Invalid input or runtime failure (including usage errors) |
| 3 | Capability not implemented in this build |

## Build (Windows, PowerShell)

```powershell
rustup default stable
cargo build --release
.\target\release\blacktoad.exe version
cargo test --workspace
```

The workspace pins `clap` to 4.4.x so it also builds on Rust 1.75. Cargo.lock is committed.

## Database URLs and secrets

Prefer the environment variable so passwords stay out of shell history, and use a read-only database account:

```powershell
$env:BLACKTOAD_DATABASE_URL = "postgres://auditor:...@host/db"
blacktoad.exe audit --database postgres
```

## Roadmap

1. CLI executable (done)
2. SQLParser-rs integration, three dialects (this milestone)
3. AST-based SQL rules
4. Python source analysis
5. Read-only database auditing
6. JSON and terminal reporting
7. Windows release build, checksums, full documentation set

Licence: MIT.
