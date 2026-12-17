//! BT-SQL-005: several statements on one line.
//!
//! Scripts legitimately contain many statements, usually one per line. Two or
//! more statements starting on the same line is the shape of a stacked-query
//! injection (`SELECT ... ; DROP TABLE ...`), so that is what is reported.

use blacktoad_core::{Confidence, Finding, Severity};
use blacktoad_parser::{ParseOutcome, ParsedStatement};

use crate::common::{Ctx, Draft};

fn first_word(s: &ParsedStatement) -> String {
    s.statement
        .to_string()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_start_matches('(')
        .to_ascii_uppercase()
}

fn is_read(word: &str) -> bool {
    matches!(word, "SELECT" | "WITH" | "SHOW" | "EXPLAIN" | "VALUES")
}

fn is_mutating(word: &str) -> bool {
    matches!(
        word,
        "DROP"
            | "TRUNCATE"
            | "DELETE"
            | "UPDATE"
            | "INSERT"
            | "ALTER"
            | "GRANT"
            | "REVOKE"
            | "CREATE"
            | "REPLACE"
            | "MERGE"
    )
}

/// `embedded` is true for SQL found in a Python string literal, where all
/// statements share one execution call rather than one source line.
pub(crate) fn check(ctx: &Ctx, outcome: &ParseOutcome, embedded: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let stmts = &outcome.statements;
    let mut i = 0;
    while i < stmts.len() {
        let line = stmts[i].line;
        let mut j = i;
        while j < stmts.len() && stmts[j].line == line {
            j += 1;
        }
        let group = &stmts[i..j];
        i = j;
        if group.len() < 2 {
            continue;
        }

        let words: Vec<String> = group.iter().map(first_word).collect();
        let mut seen_read = false;
        let mut read_then_change = false;
        for w in &words {
            if is_read(w) {
                seen_read = true;
            } else if seen_read && is_mutating(w) {
                read_then_change = true;
            }
        }
        let confidence = if read_then_change {
            Confidence::High
        } else {
            Confidence::Medium
        };
        out.push(ctx.finding(Draft {
            rule_id: "BT-SQL-005",
            severity: Severity::Medium,
            confidence,
            line,
            evidence: format!("{}   [{} statements: {}]", ctx.source_line(line), group.len(), words.join(", ")),
            explanation: if embedded {
                "One SQL string passed to an execute call contains several statements. Many drivers \
                 reject this, and where they accept it, an attacker who controls part of the text can \
                 append a statement of their choosing."
                    .into()
            } else if read_then_change {
                "A read statement is followed on the same line by a statement that changes data or schema. \
                 This is the classic stacked-query injection shape (`SELECT ...; DROP TABLE ...`)."
                    .into()
            } else {
                "Several statements start on one line. Most database drivers reject this when it reaches \
                 them as a single query, and where they accept it, an attacker who controls part of the \
                 text can append a statement of their choosing."
                    .into()
            },
            remediation: "Put each statement on its own line in scripts, and in application code execute \
                          one statement per call with bound parameters."
                .into(),
            limitations: if embedded {
                vec![
                    "Only string literals without interpolation are checked for several statements".into(),
                    "Whether the driver accepts several statements in one call depends on the driver and its settings".into(),
                ]
            } else {
                vec![
                    "Only statements on the same source line are grouped; a payload split across lines is not detected here".into(),
                    "Whether the text reaches a driver as one execution context is unknown for .sql files; the Python form of this rule checks execute() calls".into(),
                ]
            },
        }));
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::test_util::{ids, run};
    use blacktoad_core::{Confidence, Dialect};

    #[test]
    fn read_then_drop_on_one_line_is_high_confidence() {
        let f = run(
            "SELECT * FROM users WHERE id = 1; DROP TABLE users;",
            Dialect::Postgres,
        );
        assert_eq!(ids(&f), vec!["BT-SQL-005"]);
        assert_eq!(f[0].confidence, Confidence::High);
        assert!(f[0].evidence.contains("SELECT, DROP"));
    }

    #[test]
    fn two_reads_on_one_line_are_medium_confidence() {
        let f = run("SELECT 1; SELECT 2;", Dialect::Sqlite);
        assert_eq!(ids(&f), vec!["BT-SQL-005"]);
        assert_eq!(f[0].confidence, Confidence::Medium);
    }

    #[test]
    fn change_before_read_is_only_medium() {
        let f = run("UPDATE t SET a = 1; SELECT * FROM t;", Dialect::MySql);
        assert_eq!(f[0].confidence, Confidence::Medium);
    }

    #[test]
    fn one_statement_per_line_is_not_flagged() {
        let f = run("SELECT 1;\nDROP TABLE t;\nSELECT 2;\n", Dialect::Postgres);
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn single_statement_is_not_flagged() {
        assert!(run("SELECT * FROM users WHERE id = $1;", Dialect::Postgres).is_empty());
        assert!(run("", Dialect::Postgres).is_empty());
    }

    #[test]
    fn each_offending_line_gets_its_own_finding() {
        let f = run(
            "SELECT 1; SELECT 2;\nSELECT 3;\nSELECT 4; DROP TABLE t;",
            Dialect::Postgres,
        );
        assert_eq!(ids(&f), vec!["BT-SQL-005", "BT-SQL-005"]);
        assert_eq!((f[0].line, f[1].line), (1, 3));
    }
}
