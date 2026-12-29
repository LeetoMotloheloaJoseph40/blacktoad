//! Deterministic SQL security rules.
//!
//! Rules inspect either the parsed AST (BT-SQL-004, BT-SQL-005), the token
//! stream (BT-SQL-003, for constructs the parser rejects) or the parser's own
//! diagnostics (BT-SQL-010). Every finding carries evidence, a confidence and
//! its limitations: a finding is a suspicious pattern, not proof that an
//! attacker can exploit it.

mod common;
mod dynamic_sql;
mod placeholders;
mod python;
mod stacked;
mod tautology;
mod unsupported;

use blacktoad_core::Finding;
use blacktoad_parser::ParseOutcome;

pub use common::Ctx;
pub use python::{analyse_python, PythonOutcome};

/// Run every implemented SQL rule over one parsed file. Results are sorted by
/// line, then rule ID, so output is deterministic.
pub fn analyse_sql(file: &str, source: &str, outcome: &ParseOutcome) -> Vec<Finding> {
    let ctx = Ctx {
        file,
        source,
        dialect: outcome.dialect,
        dialect_known: true,
    };
    let mut findings = Vec::new();
    findings.extend(tautology::check(&ctx, outcome));
    findings.extend(stacked::check(&ctx, outcome, false));
    findings.extend(dynamic_sql::check(&ctx));
    findings.extend(unsupported::check(&ctx, outcome));
    findings.sort_by(|a, b| (a.line, &a.rule_id).cmp(&(b.line, &b.rule_id)));
    findings.dedup();
    findings
}

/// Run the token-level dynamic SQL rule (BT-SQL-003) over the body of a stored
/// routine read from a live database. `object` names the routine and becomes
/// the finding's location; line numbers are relative to `source`.
pub fn analyse_routine(
    object: &str,
    source: &str,
    dialect: blacktoad_core::Dialect,
) -> Vec<Finding> {
    let ctx = Ctx {
        file: object,
        source,
        dialect,
        dialect_known: true,
    };
    dynamic_sql::check(&ctx)
}

#[cfg(test)]
pub(crate) mod test_util {
    use blacktoad_core::{Dialect, Finding};

    pub fn run(sql: &str, dialect: Dialect) -> Vec<Finding> {
        let outcome = blacktoad_parser::parse(sql, dialect);
        crate::analyse_sql("test.sql", sql, &outcome)
    }

    pub fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule_id.as_str()).collect()
    }
}
