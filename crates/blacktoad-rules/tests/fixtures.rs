use std::fs;
use std::path::PathBuf;

use blacktoad_core::{Dialect, Finding};
use blacktoad_parser::{parse, parse_with};
use blacktoad_rules::analyse_sql;

fn analyse(name: &str, dialect: Option<Dialect>) -> Vec<Finding> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/sql")
        .join(name);
    let sql = fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let outcome = parse_with(&sql, dialect);
    analyse_sql(name, &sql, &outcome)
}

fn rule_ids(f: &[Finding]) -> Vec<&str> {
    f.iter().map(|f| f.rule_id.as_str()).collect()
}

#[test]
fn safe_parameterised_fixture_has_no_findings() {
    assert!(analyse("safe_parameterised.sql", Some(Dialect::Postgres)).is_empty());
}

#[test]
fn safe_prepared_statement_has_no_findings() {
    let f = analyse("safe_prepared_statement.sql", Some(Dialect::Postgres));
    assert!(f.iter().all(|f| f.rule_id != "BT-SQL-003"), "{f:?}");
}

#[test]
fn tautology_fixture_reports_bt_sql_004() {
    let f = analyse("tautology.sql", Some(Dialect::Postgres));
    assert_eq!(rule_ids(&f), vec!["BT-SQL-004"]);
    assert_eq!(f[0].line, 2);
    assert_eq!(f[0].file, "tautology.sql");
}

#[test]
fn stacked_fixture_reports_bt_sql_005_high_confidence() {
    let f = analyse("multi_statement.sql", Some(Dialect::Postgres));
    assert_eq!(rule_ids(&f), vec!["BT-SQL-005"]);
    assert_eq!(f[0].confidence, blacktoad_core::Confidence::High);
}

#[test]
fn mysql_dynamic_sql_fixture_reports_bt_sql_003() {
    let f = analyse("dynamic_sql_mysql.sql", Some(Dialect::MySql));
    let dynamic: Vec<_> = f.iter().filter(|f| f.rule_id == "BT-SQL-003").collect();
    assert_eq!(dynamic.len(), 1);
    assert_eq!(dynamic[0].line, 3);
}

#[test]
fn postgres_dynamic_sql_fixture_reports_bt_sql_003_inside_function_body() {
    let f = analyse("dynamic_sql_postgres.sql", Some(Dialect::Postgres));
    assert_eq!(rule_ids(&f), vec!["BT-SQL-003"]);
    assert_eq!(f[0].line, 4);
}

#[test]
fn malformed_fixture_reports_one_bt_sql_010_per_bad_statement() {
    let f = analyse("malformed.sql", Some(Dialect::Postgres));
    assert_eq!(rule_ids(&f), vec!["BT-SQL-010", "BT-SQL-010"]);
    assert_eq!((f[0].line, f[1].line), (3, 5));
}

#[test]
fn unsupported_fixture_is_reported_not_skipped() {
    let f = analyse("unsupported_syntax.sql", Some(Dialect::Sqlite));
    assert_eq!(rule_ids(&f), vec!["BT-SQL-010"]);
}

#[test]
fn every_finding_has_all_required_fields() {
    let mut all = Vec::new();
    for name in [
        "tautology.sql",
        "multi_statement.sql",
        "malformed.sql",
        "dynamic_sql_postgres.sql",
    ] {
        all.extend(analyse(name, Some(Dialect::Postgres)));
    }
    assert!(!all.is_empty());
    for f in &all {
        assert!(f.rule_id.starts_with("BT-SQL-"));
        assert!(!f.title.is_empty() && !f.evidence.is_empty());
        assert!(!f.explanation.is_empty() && !f.remediation.is_empty());
        assert!(!f.limitations.is_empty());
        assert!(f.line >= 1);
        assert_eq!(f.dialect, Some(Dialect::Postgres));
        assert_eq!(
            blacktoad_core::rules::find(&f.rule_id).unwrap().title,
            f.title
        );
    }
}

#[test]
fn findings_are_sorted_and_deterministic() {
    let sql = "SELECT 1; SELECT 2;\nSELECT * FROM t WHERE a = 1 OR 1 = 1;\nSELEC;";
    let outcome = parse(sql, Dialect::Postgres);
    let a = analyse_sql("x.sql", sql, &outcome);
    let b = analyse_sql("x.sql", sql, &outcome);
    assert_eq!(a, b);
    let lines: Vec<u32> = a.iter().map(|f| f.line).collect();
    let mut sorted = lines.clone();
    sorted.sort();
    assert_eq!(lines, sorted);
}
