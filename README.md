# BlackToad

**Inspect. Analyse. Secure.** A local-first SQL security auditor, built as a native Windows command-line application in Rust.

> **Status: pre-release, Milestone 5.** The CLI, the SQL parser (PostgreSQL, MySQL, SQLite), Python source analysis, all ten source rules (BT-SQL-001 to 010) and read-only database auditing (BT-DB-001 to 009) work. The Windows release build and the remaining documentation come in Milestones 6 and 7. BlackToad never reports "clean" for input it did not fully analyse; see the exit codes below.

## What works today

| Command | State |
|---|---|
| `blacktoad version` | Working |
| `blacktoad rules list [--format json]` | Working (catalogue of BT-SQL-001 to 010; all currently `planned`) |
| `blacktoad scan --file F` / `--path DIR` | Parses `.sql` files and analyses `.py` files, runs the rules, and prints findings with evidence, remediation and limitations (`--format json`, `--fail-on SEVERITY`, `--dialect`, `--python PATH`) |
| `blacktoad audit --database D --url U` | Read-only audit of a live database: connection security, privileges, risky settings, dynamic SQL in stored routines, sensitive-looking columns. Lists every check and what it read (`--format json`, `--fail-on`, `--accept-invalid-certs`, `--allow-plaintext`). See [docs/DATABASE_SUPPORT.md](docs/DATABASE_SUPPORT.md) |

Parsing notes: a file with diagnostics is reported as `INCOMPLETE`, never as safe. SQLParser-rs cannot distinguish invalid SQL from SQL it does not support (for example `PRAGMA`, `EXEC(...)` or `PREPARE ... FROM`), so both are reported the same way. Dialect detection is a heuristic: portable SQL is valid in all three dialects and the report lists every dialect that parsed cleanly. UTF-8 files (with or without a BOM) are supported; UTF-16 files are skipped with a clear reason.

Findings are suspicious patterns, not proof of exploitability. Each one lists its evidence, a confidence level and the limits of the check. See [docs/RULES.md](docs/RULES.md).

## Python analysis

`.py` files are analysed by a small helper written in Python (`python/blacktoad_analysis`) that parses source with the standard-library `ast` module. It **never runs, imports or evaluates** the code it reads. It finds calls such as `cursor.execute(...)`, follows simple local variables, and reports how each query was built (f-string, `.format()`, `%`, `+`, `join`) and whether parameters were bound.

BlackToad is not completely standalone: **Python 3.8 or newer must be installed** to analyse `.py` files. The helper itself is embedded in `blacktoad.exe`, so there is nothing else to install. BlackToad looks for `py -3`, `python` and `python3`; use `--python PATH` or the `BLACKTOAD_PYTHON` environment variable to choose one. SQL files never need Python. If Python is missing, `.py` files are reported as not analysed and the scan exits with code 4, never 0.

Analysis is static: values are followed through local variables (every assignment that can reach the call) and through callers in the same file, not across files. If your code has its own sanitising function, declare it in `blacktoad.toml` (`--config FILE`, example in `examples/`). See [docs/RULES.md](docs/RULES.md) for what is and is not recognised.

Also working: colour output with automatic plain fallback (`--color auto|always|never`, honours `NO_COLOR`), structured errors, stable exit codes, and password redaction for URL, libpq and ODBC-style connection strings.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean: everything was analysed and nothing at or above `--fail-on` (default `low`) was found |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Invalid input or runtime failure (including usage errors) |
| 3 | Capability not implemented in this build (not currently used) |
| 4 | Incomplete: no qualifying findings, but something was not fully analysed (parse errors, skipped files, Python files when no Python 3.8+ is installed, or database checks the account could not run) |

## Build (Windows, PowerShell)

```powershell
rustup default stable
cargo build --release   # needs the Visual C++ build tools; or download blacktoad.exe from the CI run
.\target\release\blacktoad.exe version
cargo test --workspace
```

Python helper tests (need `pip install pytest`): `cd python; python -m pytest`.

Builds with the current stable Rust. Cargo.lock is committed. TLS uses the operating system (Schannel on Windows), so no OpenSSL is needed there; on Linux `libssl-dev` and `pkg-config` are required.

## Database URLs and secrets

Prefer the environment variable so passwords stay out of shell history, and use a read-only database account:

```powershell
$env:BLACKTOAD_DATABASE_URL = "postgres://auditor:...@host/db"
blacktoad.exe audit --database postgres
```

## Roadmap

1. CLI executable (done)
2. SQLParser-rs integration, three dialects (done)
3. SQL rules 003, 004, 005, 010 (done)
4. Python source analysis, rules 001, 002, 006 to 009, hardening (this milestone)
5. Read-only database auditing (done)
6. JSON and terminal reporting
7. Windows release build, checksums, full documentation set

Licence: MIT.
