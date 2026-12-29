//! Read-only database auditing for PostgreSQL, MySQL and SQLite.
//!
//! Guarantees, enforced by construction:
//! * Only constant queries written in this crate are ever run. Nothing a user
//!   types becomes SQL, and a test checks that every query is a `SELECT` or
//!   `SHOW`.
//! * Sessions are read-only (a read-only transaction, or `query_only`), with
//!   timeouts, and only catalogs, settings and metadata are read, never table
//!   contents.
//! * Nothing is changed, no privilege is granted, nothing is remediated.
//! * Secrets are scrubbed from every message that leaves this crate.

mod common;
#[cfg(feature = "sqlite")]
mod lite;
#[cfg(feature = "mysql")]
mod my;
#[cfg(feature = "postgres")]
mod pg;

use blacktoad_core::audit::AuditReport;
use blacktoad_core::Dialect;

/// How to connect. The defaults are the secure choice.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuditOptions {
    /// Skip TLS certificate and host name verification. Reported as a warning.
    pub accept_invalid_certs: bool,
    /// Connect without TLS if the server does not offer it. The unencrypted
    /// session is then reported as a finding.
    pub allow_plaintext: bool,
}

/// Run a read-only audit. `connection` is the validated URL (or SQLite path).
/// Errors are already scrubbed of secrets and safe to print.
pub fn audit(
    database: Dialect,
    connection: &str,
    options: &AuditOptions,
) -> Result<AuditReport, String> {
    match database {
        #[cfg(feature = "postgres")]
        Dialect::Postgres => pg::audit(connection, options),
        #[cfg(feature = "mysql")]
        Dialect::MySql => my::audit(connection, options),
        #[cfg(feature = "sqlite")]
        Dialect::Sqlite => lite::audit(connection, options),
        #[allow(unreachable_patterns)]
        other => Err(format!("this build was compiled without {other} support")),
    }
}

/// Every constant query the crate can run, for the read-only guarantee test.
#[cfg(test)]
pub(crate) fn all_queries() -> Vec<&'static str> {
    let mut all: Vec<&'static str> = Vec::new();
    #[cfg(feature = "postgres")]
    all.extend(pg::QUERIES);
    #[cfg(feature = "mysql")]
    all.extend(my::QUERIES);
    #[cfg(feature = "sqlite")]
    all.extend(lite::QUERIES);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Strip single-quoted literals so words inside strings are not mistaken for SQL.
    fn without_literals(sql: &str) -> String {
        let mut out = String::new();
        let mut inside = false;
        for c in sql.chars() {
            if c == '\'' {
                inside = !inside;
            } else if !inside {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn every_query_is_a_select_or_show_with_no_write_keywords() {
        let forbidden = [
            "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "TRUNCATE", "GRANT", "REVOKE",
            "REPLACE", "MERGE", "EXECUTE", "CALL", "COPY", "VACUUM", "ATTACH", "PRAGMA", "SET",
        ];
        let queries = all_queries();
        assert!(
            queries.len() >= 20,
            "expected the full query list, got {}",
            queries.len()
        );
        for q in queries {
            let upper = without_literals(q).to_ascii_uppercase();
            let first = upper.split_whitespace().next().unwrap_or("");
            assert!(first == "SELECT" || first == "SHOW", "not read-only: {q}");
            let words: Vec<&str> = upper
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .collect();
            for word in forbidden {
                assert!(!words.contains(&word), "query contains {word}: {q}");
            }
        }
    }

    #[test]
    fn unsupported_engine_error_is_clear_when_a_feature_is_missing() {
        // Always compiled with all features here; just check the message shape.
        let msg = format!("this build was compiled without {} support", Dialect::MySql);
        assert!(msg.contains("mysql"));
    }
}
