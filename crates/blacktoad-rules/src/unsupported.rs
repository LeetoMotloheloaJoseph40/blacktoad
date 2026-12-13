//! BT-SQL-010: SQL BlackToad could not read.
//!
//! The parser cannot tell invalid SQL from SQL it does not support, and AST
//! rules cannot run on a statement that did not parse. Reporting it keeps an
//! unreadable statement from passing as safe.

use blacktoad_core::scan::DiagnosticKind;
use blacktoad_core::{Confidence, Finding, Severity};
use blacktoad_parser::ParseOutcome;

use crate::common::{Ctx, Draft};

pub(crate) fn check(ctx: &Ctx, outcome: &ParseOutcome) -> Vec<Finding> {
    outcome
        .diagnostics
        .iter()
        .map(|d| {
            let what = match d.kind {
                DiagnosticKind::Syntax => "the parser rejected this statement",
                DiagnosticKind::Tokenizer => {
                    "the tokenizer failed, so nothing after this point in the file was parsed"
                }
                DiagnosticKind::RecursionLimit => "the statement is nested too deeply to parse",
            };
            ctx.finding(Draft {
                rule_id: "BT-SQL-010",
                severity: Severity::Info,
                confidence: Confidence::High,
                line: d.line,
                evidence: format!("{}   [{}]", ctx.source_line(d.line), d.message),
                explanation: format!(
                    "BlackToad could not read this SQL under the {} dialect: {what}. It may be invalid \
                     or use syntax the parser does not support. AST rules did not check it, so the \
                     absence of other findings here is not evidence that it is safe.",
                    ctx.dialect
                ),
                remediation: "Check that the right --dialect was used. Review the statement manually, or \
                              split unsupported procedural code from plain SQL."
                    .into(),
                limitations: vec![
                    "Invalid SQL and unsupported SQL cannot be told apart".into(),
                    "Token-level rules such as BT-SQL-003 still ran on this file".into(),
                ],
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::test_util::{ids, run};
    use blacktoad_core::{Dialect, Severity};

    #[test]
    fn unsupported_syntax_is_reported_with_its_line() {
        let f = run("SELECT 1;\nPRAGMA foreign_keys = ON;\n", Dialect::Sqlite);
        assert_eq!(ids(&f), vec!["BT-SQL-010"]);
        assert_eq!(f[0].line, 2);
        assert_eq!(f[0].severity, Severity::Info);
        assert!(f[0].explanation.contains("not evidence that it is safe"));
    }

    #[test]
    fn each_bad_statement_gets_a_finding() {
        let f = run("SELEC 1;\nSELECT 2;\nFROM;", Dialect::Postgres);
        assert_eq!(ids(&f), vec!["BT-SQL-010", "BT-SQL-010"]);
    }

    #[test]
    fn unterminated_string_is_reported() {
        let f = run("SELECT 'oops;", Dialect::MySql);
        assert_eq!(ids(&f), vec!["BT-SQL-010"]);
    }

    #[test]
    fn valid_sql_has_no_unsupported_finding() {
        assert!(run("SELECT id FROM users WHERE id = $1;", Dialect::Postgres).is_empty());
    }
}
