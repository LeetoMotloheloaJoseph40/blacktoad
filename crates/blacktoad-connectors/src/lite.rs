//! SQLite audit. The file is opened read-only with `query_only` on, only
//! constant queries run, and only schema metadata is read, never table rows.
//!
//! SQLite has no server, accounts or network layer, and most of its settings
//! belong to the connection rather than the file, so this audit is smaller than
//! the others. Checks that cannot apply say so.

use std::path::Path;

use blacktoad_core::audit::AuditReport;
use blacktoad_core::{Confidence, Dialect, Severity};
use rusqlite::{Connection, OpenFlags};

use crate::common::{sensitive_columns, sensitive_columns_finding, Audit, Checked, Column, Spec};
use crate::AuditOptions;

const Q_VERSION: &str = "SELECT sqlite_version()";
const Q_SCHEMA: &str =
    "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name";
const Q_COLUMNS: &str =
    "SELECT m.name, p.name, p.type FROM sqlite_master m, pragma_table_info(m.name) p \
    WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' ORDER BY 1";

/// Every query this module can run, for the read-only guarantee test.
#[cfg(test)]
pub(crate) const QUERIES: [&str; 3] = [Q_VERSION, Q_SCHEMA, Q_COLUMNS];

/// Functions that read or write files or load code. Schema objects (views,
/// triggers, generated columns) that call them run with the privileges of
/// whoever opens the database.
const DANGEROUS_FUNCTIONS: [&str; 6] = [
    "load_extension",
    "readfile",
    "writefile",
    "edit",
    "fts3_tokenizer",
    "zipfile",
];

pub(crate) fn dangerous_calls(sql: &str) -> Vec<&'static str> {
    let lower = sql.to_ascii_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .collect();
    DANGEROUS_FUNCTIONS
        .iter()
        .copied()
        .filter(|f| words.contains(f))
        .collect()
}

fn strip_scheme(connection: &str) -> &str {
    connection
        .strip_prefix("sqlite://")
        .or_else(|| connection.strip_prefix("sqlite:"))
        .unwrap_or(connection)
}

#[cfg(unix)]
fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).ok().map(|m| m.permissions().mode())
}

#[cfg(not(unix))]
fn file_mode(_path: &Path) -> Option<u32> {
    None
}

pub fn audit(connection: &str, _options: &AuditOptions) -> Result<AuditReport, String> {
    let path_text = strip_scheme(connection);
    let path = Path::new(path_text);
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("cannot open '{path_text}' read-only: {e}"))?;
    conn.execute_batch("PRAGMA query_only = ON").map_err(|e| {
        format!("cannot make the connection read-only, so the audit was not run: {e}")
    })?;
    let version: String = conn
        .query_row(Q_VERSION, [], |r| r.get(0))
        .map_err(|e| format!("'{path_text}' is not readable as a SQLite database: {e}"))?;
    // Opening is lazy: the first real query fails with "file is not a database".
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_err(|e| format!("'{path_text}' is not a SQLite database: {e}"))?;

    let mut audit = Audit::new(Dialect::Sqlite, path_text.to_string());
    audit.not_applicable(
        "BT-DB-001",
        "No query: SQLite is opened as a local file",
        "SQLite has no network connection to encrypt",
    );
    audit.not_applicable(
        "BT-DB-002",
        "No query: SQLite has no accounts",
        "SQLite has no accounts; this audit opened the file read-only",
    );
    check_file_permissions(&mut audit, path);
    check_schema_objects(&mut audit, &conn);
    check_columns(&mut audit, &conn);

    Ok(AuditReport {
        database: Dialect::Sqlite,
        target: path_text.to_string(),
        server_version: format!("SQLite {version}"),
        account: "(file access)".into(),
        checks: audit.checks,
        findings: audit.findings,
        warnings: Vec::new(),
    })
}

fn check_file_permissions(audit: &mut Audit, path: &Path) {
    let reads = "Operating-system permission bits of the database file (Unix only)";
    match file_mode(path) {
        None => audit.not_applicable(
            "BT-DB-009",
            reads,
            "file permissions are not inspected on this platform",
        ),
        Some(mode) => audit.run("BT-DB-009", reads, |a| {
            let readable = mode & 0o004 != 0;
            let writable = mode & 0o002 != 0;
            if !readable && !writable {
                return Ok(Checked::found(vec![]));
            }
            let what = if writable {
                "writable by every local user"
            } else {
                "readable by every local user"
            };
            Ok(Checked::found(vec![a.finding(Spec {
                rule_id: "BT-DB-009",
                severity: if writable { Severity::High } else { Severity::Medium },
                confidence: Confidence::High,
                object: None,
                evidence: format!("mode {:04o}: the file is {what}", mode & 0o7777),
                explanation: "SQLite relies entirely on file permissions for access control, so any local \
                              user or service can read this database, and change it if it is writable."
                    .into(),
                remediation: "chmod 600 (or 640 with a dedicated group) on the database file, and keep it \
                              in a directory that other users cannot list."
                    .into(),
                limitations: vec![
                    "Directory permissions, ACLs and the -wal and -journal files are not examined".into(),
                ],
            })]))
        }),
    }
}

fn check_schema_objects(audit: &mut Audit, conn: &Connection) {
    audit.run(
        "BT-DB-007",
        "sqlite_master: stored view, trigger and table definitions, scanned for file or extension functions",
        |a| {
            let mut stmt = conn.prepare(Q_SCHEMA).map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
                })
                .map_err(|e| e.to_string())?;
            let mut findings = Vec::new();
            for row in rows {
                let (kind, name, sql) = row.map_err(|e| e.to_string())?;
                let calls = dangerous_calls(&sql);
                if calls.is_empty() {
                    continue;
                }
                findings.push(a.finding(Spec {
                    rule_id: "BT-DB-007",
                    severity: Severity::High,
                    confidence: Confidence::Medium,
                    object: Some(format!("{kind} {name}")),
                    evidence: format!("{kind} {name} calls {}", calls.join(", ")),
                    explanation: "This stored object calls a function that reads or writes files or loads \
                                  code. It runs with the privileges of whoever opens the database, so a \
                                  database file received from someone else can act on the local system."
                        .into(),
                    remediation: "Remove the call from the schema, open untrusted databases with \
                                  PRAGMA trusted_schema = OFF, and never enable load_extension for \
                                  database files you did not create."
                        .into(),
                    limitations: vec![
                        "Matched by function name in the stored SQL text; a name inside a string literal also matches".into(),
                    ],
                }));
            }
            Ok(Checked::found(findings))
        },
    );
}

fn check_columns(audit: &mut Audit, conn: &Connection) {
    audit.run(
        "BT-DB-008",
        "sqlite_master and pragma_table_info: table and column names and types (no table data)",
        |a| {
            let mut stmt = conn.prepare(Q_COLUMNS).map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(Column {
                        schema: "main".into(),
                        table: r.get(0)?,
                        name: r.get(1)?,
                        data_type: r.get(2)?,
                    })
                })
                .map_err(|e| e.to_string())?;
            let columns: Vec<Column> = rows.collect::<Result<_, _>>().map_err(|e| e.to_string())?;
            let found = sensitive_columns(&columns);
            Ok(Checked::found(
                sensitive_columns_finding(a, &found).into_iter().collect(),
            ))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_dangerous_functions_by_whole_word() {
        assert_eq!(
            dangerous_calls("CREATE VIEW v AS SELECT readfile('/etc/passwd')"),
            vec!["readfile"]
        );
        assert_eq!(
            dangerous_calls("SELECT LOAD_EXTENSION('x'), writefile('a','b')"),
            vec!["load_extension", "writefile"]
        );
        assert!(dangerous_calls("CREATE TABLE edits (id INTEGER, readfile_count INT)").is_empty());
        assert!(dangerous_calls("SELECT 1").is_empty());
    }

    #[test]
    fn scheme_prefixes_are_removed() {
        assert_eq!(strip_scheme("sqlite://app.db"), "app.db");
        assert_eq!(strip_scheme("sqlite:app.db"), "app.db");
        assert_eq!(strip_scheme(r".\app.db"), r".\app.db");
    }
}
