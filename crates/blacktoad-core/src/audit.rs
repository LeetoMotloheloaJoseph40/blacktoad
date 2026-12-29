//! Result types for read-only database audits.
//!
//! An audit is a list of *checks*. Each check says what it read and ends in
//! one of five states, so a reader can always tell a check that passed from
//! one that could not run. Checks that could not run (missing privileges,
//! unsupported server version) make the audit incomplete, never clean.

use serde::Serialize;

use crate::scan::ScanStatus;
use crate::{Dialect, Finding, Severity};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CheckStatus {
    /// The check ran and found nothing.
    Passed,
    /// The check ran and reported this many findings.
    Findings { count: usize },
    /// The check ran, but only part of what it needed was readable.
    Partial { reason: String },
    /// The check could not run, for example for lack of privileges.
    Skipped { reason: String },
    /// The check does not apply to this database.
    NotApplicable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckResult {
    /// The rule this check supports, such as `BT-DB-001`.
    pub rule_id: String,
    pub title: String,
    /// Plain-language description of exactly what is read.
    pub reads: String,
    pub status: CheckStatus,
}

impl CheckResult {
    pub fn is_incomplete(&self) -> bool {
        matches!(
            self.status,
            CheckStatus::Partial { .. } | CheckStatus::Skipped { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditReport {
    pub database: Dialect,
    /// The connection target with secrets redacted.
    pub target: String,
    pub server_version: String,
    /// The database account the audit ran as.
    pub account: String,
    pub checks: Vec<CheckResult>,
    pub findings: Vec<Finding>,
    /// Things the reader should know about how the audit ran.
    pub warnings: Vec<String>,
}

impl AuditReport {
    /// Findings win over incompleteness; incompleteness wins over "clean".
    pub fn status(&self, fail_on: Severity) -> ScanStatus {
        if self.findings.iter().any(|f| f.severity >= fail_on) {
            ScanStatus::Findings
        } else if self.checks.iter().any(CheckResult::is_incomplete) {
            ScanStatus::Incomplete
        } else {
            ScanStatus::Clean
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Confidence;

    fn check(status: CheckStatus) -> CheckResult {
        CheckResult {
            rule_id: "BT-DB-001".into(),
            title: "t".into(),
            reads: "r".into(),
            status,
        }
    }

    fn finding(sev: Severity) -> Finding {
        Finding {
            rule_id: "BT-DB-001".into(),
            title: "t".into(),
            severity: sev,
            confidence: Confidence::High,
            file: "db".into(),
            line: 0,
            dialect: Some(Dialect::Postgres),
            evidence: "e".into(),
            explanation: "x".into(),
            remediation: "r".into(),
            limitations: vec![],
        }
    }

    fn report(checks: Vec<CheckResult>, findings: Vec<Finding>) -> AuditReport {
        AuditReport {
            database: Dialect::Postgres,
            target: "t".into(),
            server_version: "16".into(),
            account: "a".into(),
            checks,
            findings,
            warnings: vec![],
        }
    }

    #[test]
    fn clean_only_when_every_check_ran() {
        let r = report(
            vec![
                check(CheckStatus::Passed),
                check(CheckStatus::NotApplicable { reason: "x".into() }),
            ],
            vec![],
        );
        assert_eq!(r.status(Severity::Low), ScanStatus::Clean);
    }

    #[test]
    fn skipped_or_partial_checks_make_the_audit_incomplete() {
        for status in [
            CheckStatus::Skipped {
                reason: "no privilege".into(),
            },
            CheckStatus::Partial {
                reason: "some".into(),
            },
        ] {
            let r = report(vec![check(CheckStatus::Passed), check(status)], vec![]);
            assert_eq!(r.status(Severity::Low), ScanStatus::Incomplete);
        }
    }

    #[test]
    fn findings_respect_the_threshold() {
        let r = report(
            vec![check(CheckStatus::Findings { count: 1 })],
            vec![finding(Severity::Medium)],
        );
        assert_eq!(r.status(Severity::Medium), ScanStatus::Findings);
        assert_eq!(r.status(Severity::High), ScanStatus::Clean);
    }

    #[test]
    fn check_status_serialises_with_a_state_tag() {
        let v = serde_json::to_value(CheckStatus::Skipped { reason: "r".into() }).unwrap();
        assert_eq!(v["state"], "skipped");
        assert_eq!(v["reason"], "r");
    }
}
