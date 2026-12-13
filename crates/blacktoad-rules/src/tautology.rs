//! BT-SQL-004: always-true predicates.
//!
//! Injection payloads such as `' OR 1=1 --` turn a filter into "match every
//! row". Two shapes are reported:
//! * an always-true operand of `OR` anywhere in a statement (Medium);
//! * a whole `WHERE` clause that is always true (Info, because `WHERE 1=1`
//!   is a common idiom in hand-written query builders).

use std::ops::ControlFlow;

use blacktoad_core::{Confidence, Finding, Severity};
use blacktoad_parser::{ParseOutcome, ParsedStatement};
use sqlparser::ast::{visit_expressions, BinaryOperator, Expr, SetExpr, Statement, Value};

use crate::common::{Ctx, Draft};

const LIMITS: [&str; 2] = [
    "Only comparisons between two literals (and TRUE) are recognised; forms such as `x = x` or `1 + 0 = 1` are not",
    "The reported line is where the statement starts, not necessarily where the predicate is",
];

fn unwrap_nested(e: &Expr) -> &Expr {
    match e {
        Expr::Nested(inner) => unwrap_nested(inner),
        other => other,
    }
}

enum Lit {
    Num(f64),
    Text(String),
}

fn literal(e: &Expr) -> Option<Lit> {
    let Expr::Value(v) = unwrap_nested(e) else {
        return None;
    };
    match &v.value {
        Value::Number(s, _) => s.parse::<f64>().ok().map(Lit::Num),
        Value::SingleQuotedString(s) => Some(Lit::Text(s.clone())),
        _ => None,
    }
}

pub(crate) fn is_always_true(e: &Expr) -> bool {
    match unwrap_nested(e) {
        Expr::Value(v) if matches!(v.value, Value::Boolean(true)) => true,
        Expr::BinaryOp { left, op, right } => match (literal(left), literal(right)) {
            (Some(Lit::Num(a)), Some(Lit::Num(b))) => match op {
                BinaryOperator::Eq => a == b,
                BinaryOperator::NotEq => a != b,
                BinaryOperator::Lt => a < b,
                BinaryOperator::LtEq => a <= b,
                BinaryOperator::Gt => a > b,
                BinaryOperator::GtEq => a >= b,
                _ => false,
            },
            (Some(Lit::Text(a)), Some(Lit::Text(b))) => match op {
                BinaryOperator::Eq => a == b,
                BinaryOperator::NotEq => a != b,
                _ => false,
            },
            _ => false,
        },
        _ => false,
    }
}

fn or_tautologies(stmt: &Statement) -> Vec<String> {
    let mut hits = Vec::new();
    let _ = visit_expressions(stmt, |e| {
        if let Expr::BinaryOp {
            left,
            op: BinaryOperator::Or,
            right,
        } = e
        {
            for side in [left, right] {
                if is_always_true(side) {
                    hits.push(unwrap_nested(side).to_string());
                }
            }
        }
        ControlFlow::<()>::Continue(())
    });
    hits
}

fn bare_where_tautology(stmt: &Statement) -> Option<String> {
    let Statement::Query(q) = stmt else {
        return None;
    };
    let SetExpr::Select(select) = q.body.as_ref() else {
        return None;
    };
    let cond = select.selection.as_ref()?;
    is_always_true(cond).then(|| unwrap_nested(cond).to_string())
}

pub(crate) fn check(ctx: &Ctx, outcome: &ParseOutcome) -> Vec<Finding> {
    let mut out = Vec::new();
    for ParsedStatement { statement, line } in &outcome.statements {
        for predicate in or_tautologies(statement) {
            out.push(ctx.finding(Draft {
                rule_id: "BT-SQL-004",
                severity: Severity::Medium,
                confidence: Confidence::High,
                line: *line,
                evidence: format!("{}   [always-true predicate: {predicate}]", ctx.source_line(*line)),
                explanation: format!(
                    "The condition `{predicate}` is always true and is combined with OR, so it makes the \
                     filter match every row. Injected input such as `' OR 1=1 --` produces exactly this \
                     shape. In a hand-written script it can be intentional."
                ),
                remediation: "Remove the condition if it is not intended. If this SQL is assembled from \
                              user input in application code, use bound parameters instead of building \
                              the string."
                    .into(),
                limitations: LIMITS.iter().map(|s| s.to_string()).collect(),
            }));
        }
        if let Some(predicate) = bare_where_tautology(statement) {
            out.push(
                ctx.finding(Draft {
                    rule_id: "BT-SQL-004",
                    severity: Severity::Info,
                    confidence: Confidence::Low,
                    line: *line,
                    evidence: format!("{}   [WHERE {predicate}]", ctx.source_line(*line)),
                    explanation:
                        "The whole WHERE clause is always true. This is a common idiom in query \
                              builders that append `AND ...` conditions, so it is reported only as \
                              information."
                            .into(),
                    remediation:
                        "If conditions are appended to this query from user input, build them with \
                              bound parameters rather than string concatenation."
                            .into(),
                    limitations: LIMITS.iter().map(|s| s.to_string()).collect(),
                }),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::test_util::{ids, run};
    use blacktoad_core::{Confidence, Dialect, Severity};

    #[test]
    fn flags_numeric_tautology_after_or() {
        let f = run(
            "SELECT * FROM users WHERE name = 'x' OR 1 = 1;",
            Dialect::Postgres,
        );
        assert_eq!(ids(&f), vec!["BT-SQL-004"]);
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].confidence, Confidence::High);
        assert!(f[0].evidence.contains("1 = 1"));
    }

    #[test]
    fn flags_string_tautology_and_parenthesised_form() {
        let f = run(
            "SELECT * FROM t WHERE a = 1 OR ('a' = 'a');",
            Dialect::MySql,
        );
        assert_eq!(ids(&f), vec!["BT-SQL-004"]);
        let f = run("SELECT * FROM t WHERE a = 1 OR 2 > 1;", Dialect::Sqlite);
        assert_eq!(ids(&f), vec!["BT-SQL-004"]);
    }

    #[test]
    fn flags_tautology_inside_subquery_and_delete() {
        let f = run(
            "SELECT * FROM t WHERE id IN (SELECT id FROM u WHERE x = 1 OR 1 = 1);",
            Dialect::Postgres,
        );
        assert_eq!(ids(&f), vec!["BT-SQL-004"]);
        let f = run("DELETE FROM t WHERE id = 5 OR TRUE;", Dialect::Postgres);
        assert_eq!(ids(&f), vec!["BT-SQL-004"]);
    }

    #[test]
    fn bare_where_one_equals_one_is_info_low_confidence() {
        let f = run("SELECT * FROM t WHERE 1 = 1;", Dialect::Postgres);
        assert_eq!(ids(&f), vec!["BT-SQL-004"]);
        assert_eq!(f[0].severity, Severity::Info);
        assert_eq!(f[0].confidence, Confidence::Low);
    }

    #[test]
    fn query_builder_idiom_with_and_is_not_flagged() {
        let f = run(
            "SELECT * FROM t WHERE 1 = 1 AND status = 'open';",
            Dialect::Postgres,
        );
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn ordinary_predicates_are_not_flagged() {
        for sql in [
            "SELECT * FROM t WHERE a = 1 OR b = 2;",
            "SELECT * FROM t WHERE id = $1;",
            "SELECT 1 = 1 FROM t;",
            "SELECT * FROM t WHERE a = 1 OR 1 = 2;",
            "SELECT * FROM t WHERE a = 1 OR 'a' = 'b';",
        ] {
            let f = run(sql, Dialect::Postgres);
            assert!(f.is_empty(), "{sql}: {f:?}");
        }
    }
}
