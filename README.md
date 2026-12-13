# BlackToad

**Inspect. Analyse. Secure.** A local-first SQL security auditor, built as a native Windows command-line application in Rust.

> **Status: pre-release, Milestone 3.** The CLI, the SQL parser (PostgreSQL, MySQL, SQLite) and four SQL rules work: BT-SQL-003, 004, 005 and 010. Python analysis (BT-SQL-001, 002, 006 to 009) and database auditing are **not implemented yet**. BlackToad never reports "clean" for input it did not fully analyse; see the exit codes below.

## What works today

| Command | State |
|---|---|
| `blacktoad version` | Working |
| `blacktoad rules list [--format json]` | Working (catalogue of BT-SQL-001 to 010; all currently `planned`) |
| `blacktoad scan --file F` / `--path DIR` | Parses `.sql` files and runs the SQL rules; prints findings with evidence, remediation and limitations (`--format json`, `--fail-on SEVERITY`); Python files are listed as not analysed |
| `blacktoad audit --database D --url U` | URL validation and secret redaction only; exits 3 (not implemented) |

Parsing notes: a file with diagnostics is reported as `INCOMPLETE`, never as safe. SQLParser-rs cannot distinguish invalid SQL from SQL it does not support (for example `PRAGMA`, `EXEC(...)` or `PREPARE ... FROM`), so both are reported the same way. Dialect detection is a heuristic: portable SQL is valid in all three dialects and the report lists every dialect that parsed cleanly. UTF-8 files (with or without a BOM) are supported; UTF-16 files are skipped with a clear reason.

Findings are suspicious patterns, not proof of exploitability. Each one lists its evidence, a confidence level and the limits of the check. See [docs/RULES.md](docs/RULES.md).

Also working: colour output with automatic plain fallback (`--color auto|always|never`, honours `NO_COLOR`), structured errors, stable exit codes, and password redaction for URL, libpq and ODBC-style connection strings.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean: everything was analysed and nothing at or above `--fail-on` (default `low`) was found |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Invalid input or runtime failure (including usage errors) |
| 3 | Capability not implemented in this build (`audit`) |
| 4 | Incomplete: no qualifying findings, but some input was not fully analysed (parse errors, skipped files, Python files until Milestone 4) |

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
2. SQLParser-rs integration, three dialects (done)
3. SQL rules 003, 004, 005, 010 (this milestone)
4. Python source analysis
5. Read-only database auditing
6. JSON and terminal reporting
7. Windows release build, checksums, full documentation set

Licence: MIT.
