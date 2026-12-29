//! Helpers shared by the engine modules.

use blacktoad_core::audit::{CheckResult, CheckStatus};
use blacktoad_core::rules;
use blacktoad_core::{Confidence, Dialect, Finding, Severity};

/// What a finished check produced.
pub(crate) struct Checked {
    pub findings: Vec<Finding>,
    /// Set when only part of the needed data was readable.
    pub partial: Option<String>,
}

impl Checked {
    pub fn found(findings: Vec<Finding>) -> Self {
        Checked {
            findings,
            partial: None,
        }
    }
}

/// A check either produces results or says why it could not run.
pub(crate) type CheckOutput = Result<Checked, String>;

/// Everything a finding needs besides the target and dialect.
pub(crate) struct Spec {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    /// A database object the finding is about, such as `public.unsafe_fn`.
    pub object: Option<String>,
    pub evidence: String,
    pub explanation: String,
    pub remediation: String,
    pub limitations: Vec<String>,
}

/// Collects checks and findings for one audit.
pub(crate) struct Audit {
    pub dialect: Dialect,
    pub target: String,
    pub checks: Vec<CheckResult>,
    pub findings: Vec<Finding>,
}

impl Audit {
    pub fn new(dialect: Dialect, target: String) -> Self {
        Audit {
            dialect,
            target,
            checks: Vec::new(),
            findings: Vec::new(),
        }
    }

    fn title(rule_id: &str) -> String {
        rules::find(rule_id)
            .map(|r| r.title.to_string())
            .unwrap_or_else(|| rule_id.to_string())
    }

    pub fn finding(&self, spec: Spec) -> Finding {
        let file = match &spec.object {
            Some(object) => format!("{}#{object}", self.target),
            None => self.target.clone(),
        };
        Finding {
            rule_id: spec.rule_id.to_string(),
            title: Self::title(spec.rule_id),
            severity: spec.severity,
            confidence: spec.confidence,
            file,
            line: 0,
            dialect: Some(self.dialect),
            evidence: spec.evidence,
            explanation: spec.explanation,
            remediation: spec.remediation,
            limitations: spec.limitations,
        }
    }

    /// Run one check. The closure sees the audit (to build findings) and
    /// returns what it found, or the reason it could not run.
    pub fn run(
        &mut self,
        rule_id: &'static str,
        reads: &str,
        check: impl FnOnce(&Audit) -> CheckOutput,
    ) {
        let outcome = check(self);
        let status = match outcome {
            Ok(done) => {
                let count = done.findings.len();
                self.findings.extend(done.findings);
                match done.partial {
                    Some(reason) => CheckStatus::Partial { reason },
                    None if count == 0 => CheckStatus::Passed,
                    None => CheckStatus::Findings { count },
                }
            }
            Err(reason) => CheckStatus::Skipped { reason },
        };
        self.checks.push(CheckResult {
            rule_id: rule_id.to_string(),
            title: Self::title(rule_id),
            reads: reads.to_string(),
            status,
        });
    }

    pub fn not_applicable(&mut self, rule_id: &'static str, reads: &str, reason: &str) {
        self.checks.push(CheckResult {
            rule_id: rule_id.to_string(),
            title: Self::title(rule_id),
            reads: reads.to_string(),
            status: CheckStatus::NotApplicable {
                reason: reason.to_string(),
            },
        });
    }
}

/// Host part of a connection URL, for deciding whether a connection is local.
pub(crate) fn host_of(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or("");
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or("");
    if let Some(stripped) = hostport.strip_prefix('[') {
        return stripped.split(']').next().unwrap_or("").to_string();
    }
    hostport.split(':').next().unwrap_or("").to_string()
}

pub(crate) fn is_loopback(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h.is_empty() || h == "localhost" || h == "::1" || h.starts_with("127.") || h.starts_with('/')
}

/// A column from the schema metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Column {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub data_type: String,
}

const SECRET_WORDS: [&str; 12] = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "ssn",
    "card_number",
    "cvv",
];
const NOT_SECRET_SUFFIXES: [&str; 5] = ["hash", "hashed", "digest", "encrypted", "salt"];
const NON_TEXT_TYPES: [&str; 12] = [
    "boolean",
    "bool",
    "tinyint",
    "int",
    "integer",
    "bigint",
    "smallint",
    "timestamp",
    "timestamptz",
    "date",
    "datetime",
    "numeric",
];

/// Columns whose names suggest they hold secrets, judged from metadata only.
/// Names that say they are hashed or encrypted, and non-text types, are skipped.
pub(crate) fn sensitive_columns(columns: &[Column]) -> Vec<Column> {
    columns
        .iter()
        .filter(|c| {
            let name = c.name.to_ascii_lowercase();
            let ty = c.data_type.to_ascii_lowercase();
            SECRET_WORDS.iter().any(|w| name.contains(w))
                && !NOT_SECRET_SUFFIXES.iter().any(|s| name.contains(s))
                && !NON_TEXT_TYPES
                    .iter()
                    .any(|t| ty == *t || ty.starts_with(&format!("{t} ")))
        })
        .cloned()
        .collect()
}

pub(crate) fn list_limited(items: &[String], limit: usize) -> String {
    if items.len() <= limit {
        items.join(", ")
    } else {
        format!(
            "{}, and {} more",
            items[..limit].join(", "),
            items.len() - limit
        )
    }
}

/// Shared finding for BT-DB-008, so every engine reports it the same way.
pub(crate) fn sensitive_columns_finding(audit: &Audit, found: &[Column]) -> Option<Finding> {
    if found.is_empty() {
        return None;
    }
    let names: Vec<String> = found
        .iter()
        .map(|c| format!("{}.{}.{}", c.schema, c.table, c.name))
        .collect();
    Some(audit.finding(Spec {
        rule_id: "BT-DB-008",
        severity: Severity::Info,
        confidence: Confidence::Low,
        object: None,
        evidence: format!("{} column(s): {}", found.len(), list_limited(&names, 8)),
        explanation: "These column names suggest they may hold passwords, tokens or other secrets. \
                      BlackToad reads only table and column names, never data, so it cannot tell \
                      whether the values are stored safely."
            .into(),
        remediation: "Check that passwords are stored as salted hashes (argon2, bcrypt or scrypt) and \
                      that tokens and keys are encrypted or stored in a secrets manager, and restrict \
                      who can read these columns."
            .into(),
        limitations: vec![
            "Judged from column names and types only; no data was read".into(),
            "Names that say hash, digest, salt or encrypted are not reported".into(),
        ],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn col(name: &str, ty: &str) -> Column {
        Column {
            schema: "s".into(),
            table: "t".into(),
            name: name.into(),
            data_type: ty.into(),
        }
    }

    #[test]
    fn host_extraction_handles_userinfo_ports_and_ipv6() {
        assert_eq!(
            host_of("postgres://u:p@db.example.com:5432/app"),
            "db.example.com"
        );
        assert_eq!(host_of("mysql://u@127.0.0.1/db"), "127.0.0.1");
        assert_eq!(host_of("postgres://[::1]:5432/db"), "::1");
        assert_eq!(host_of("postgres://u:p%40ss@h/db?x=1"), "h");
    }

    #[test]
    fn loopback_detection() {
        for h in [
            "localhost",
            "LOCALHOST",
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "",
            "/var/run/postgresql",
        ] {
            assert!(is_loopback(h), "{h}");
        }
        for h in ["db.example.com", "10.0.0.5", "192.168.1.2"] {
            assert!(!is_loopback(h), "{h}");
        }
    }

    #[test]
    fn sensitive_columns_match_names_but_skip_hashed_and_non_text() {
        let cols = vec![
            col("password", "text"),
            col("api_token", "varchar"),
            col("password_hash", "text"),
            col("token_expires_at", "timestamp"),
            col("is_password_set", "boolean"),
            col("email", "text"),
            col("Card_Number", "character varying"),
        ];
        let names: Vec<_> = sensitive_columns(&cols)
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(names, vec!["password", "api_token", "Card_Number"]);
    }

    #[test]
    fn long_lists_are_shortened() {
        let items: Vec<String> = (1..=12).map(|i| i.to_string()).collect();
        assert_eq!(list_limited(&items, 3), "1, 2, 3, and 9 more");
        assert_eq!(list_limited(&items[..2], 3), "1, 2");
    }

    #[test]
    fn audit_records_statuses_and_takes_titles_from_the_catalogue() {
        let mut a = Audit::new(Dialect::Postgres, "db".into());
        a.run("BT-DB-001", "reads", |_| Ok(Checked::found(vec![])));
        a.run("BT-DB-002", "reads", |_| Err("denied".into()));
        a.run("BT-DB-003", "reads", |a| {
            Ok(Checked {
                findings: vec![a.finding(Spec {
                    rule_id: "BT-DB-003",
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    object: Some("x".into()),
                    evidence: "e".into(),
                    explanation: "x".into(),
                    remediation: "r".into(),
                    limitations: vec![],
                })],
                partial: Some("some".into()),
            })
        });
        a.not_applicable("BT-DB-009", "reads", "n/a");
        assert!(matches!(a.checks[0].status, CheckStatus::Passed));
        assert!(matches!(a.checks[1].status, CheckStatus::Skipped { .. }));
        assert!(matches!(a.checks[2].status, CheckStatus::Partial { .. }));
        assert_eq!(a.findings[0].file, "db#x");
        assert_eq!(
            a.findings[0].title,
            "Server does not enforce encrypted connections"
        );
    }
}
