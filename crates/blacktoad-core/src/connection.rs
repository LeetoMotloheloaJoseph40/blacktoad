use std::path::Path;

use crate::redact::redact_connection_string;
use crate::{BlackToadError, Dialect, Result};

/// A connection setting that passed validation. It only ever exposes the
/// redacted form; the raw URL is not stored here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedConnection {
    pub database: Dialect,
    pub redacted: String,
}

/// Validate a connection setting without connecting to anything.
///
/// Error messages never contain the raw URL.
pub fn validate_connection(database: Dialect, url: &str) -> Result<ValidatedConnection> {
    let url = url.trim();
    if url.is_empty() {
        return Err(BlackToadError::InvalidInput(
            "the database URL is empty".into(),
        ));
    }
    let redacted = redact_connection_string(url);

    match database {
        Dialect::Postgres => require_scheme(
            url,
            &redacted,
            &["postgres://", "postgresql://"],
            "postgres",
        )?,
        Dialect::MySql => require_scheme(url, &redacted, &["mysql://"], "mysql")?,
        Dialect::Sqlite => {
            let path = url
                .strip_prefix("sqlite://")
                .or_else(|| url.strip_prefix("sqlite:"))
                .unwrap_or(url);
            // Checked up front so a typo can never cause a database file to be
            // created by a driver that opens missing files on connect.
            let p = Path::new(path);
            if !p.is_file() {
                return Err(BlackToadError::InvalidInput(format!(
                    "SQLite database file not found: '{path}'"
                )));
            }
        }
    }
    Ok(ValidatedConnection { database, redacted })
}

fn require_scheme(url: &str, redacted: &str, schemes: &[&str], name: &str) -> Result<()> {
    let lower = url.to_ascii_lowercase();
    if schemes.iter().any(|s| lower.starts_with(s)) {
        Ok(())
    } else {
        Err(BlackToadError::InvalidInput(format!(
            "'{redacted}' is not a valid {name} URL; expected it to start with {}",
            schemes.join(" or ")
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_matching_scheme_and_redacts() {
        let c = validate_connection(Dialect::Postgres, "postgresql://u:secret@h/db").unwrap();
        assert_eq!(c.redacted, "postgresql://u:****@h/db");
    }

    #[test]
    fn rejects_wrong_scheme_without_leaking_secret() {
        let e = validate_connection(Dialect::Postgres, "mysql://u:secret@h/db").unwrap_err();
        let msg = e.to_string();
        assert!(!msg.contains("secret"), "{msg}");
        assert!(msg.contains("postgres"));
    }

    #[test]
    fn rejects_empty_url() {
        assert!(validate_connection(Dialect::MySql, "   ").is_err());
    }

    #[test]
    fn sqlite_requires_an_existing_file() {
        assert!(validate_connection(Dialect::Sqlite, "definitely/not/here.db").is_err());
        let exe = std::env::current_exe().unwrap();
        assert!(validate_connection(Dialect::Sqlite, exe.to_str().unwrap()).is_ok());
    }
}
