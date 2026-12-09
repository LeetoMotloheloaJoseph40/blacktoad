# BlackToad

**Inspect. Analyse. Secure.** A local-first SQL security auditor, built as a native Windows command-line application in Rust.

> **Status: pre-release, Milestone 1.** The CLI foundation works. SQL analysis, Python analysis and database auditing are **not implemented yet**. BlackToad will not report "no findings" for anything it has not analysed: `scan` exits with code 3 until the analysis engines land.

## What works today

| Command | State |
|---|---|
| `blacktoad version` | Working |
| `blacktoad rules list [--format json]` | Working (catalogue of BT-SQL-001 to 010; all currently `planned`) |
| `blacktoad scan --file F` / `--path DIR` | File discovery and validation only; exits 3 (analysis not implemented) |
| `blacktoad audit --database D --url U` | URL validation and secret redaction only; exits 3 (not implemented) |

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

1. CLI executable (this milestone)
2. SQLParser-rs integration, three dialects
3. AST-based SQL rules
4. Python source analysis
5. Read-only database auditing
6. JSON and terminal reporting
7. Windows release build, checksums, full documentation set

Licence: MIT.
