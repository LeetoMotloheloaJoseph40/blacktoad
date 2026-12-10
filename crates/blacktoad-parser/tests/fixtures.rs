use std::fs;
use std::path::PathBuf;

use blacktoad_core::Dialect;
use blacktoad_parser::{parse, parse_detecting};

fn fixture(name: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/sql")
        .join(name);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[test]
fn safe_parameterised_fixture_is_complete_in_postgres() {
    let o = parse(&fixture("safe_parameterised.sql"), Dialect::Postgres);
    assert!(o.is_complete(), "{:?}", o.diagnostics);
    assert_eq!(o.statements.len(), 1);
}

#[test]
fn postgres_function_is_postgres_only() {
    let sql = fixture("postgres_function.sql");
    assert!(parse(&sql, Dialect::Postgres).is_complete());
    assert!(!parse(&sql, Dialect::MySql).is_complete());
    assert!(!parse(&sql, Dialect::Sqlite).is_complete());
    assert_eq!(parse_detecting(&sql).candidates, vec![Dialect::Postgres]);
}

#[test]
fn auto_increment_is_mysql_only() {
    let o = parse_detecting(&fixture("mysql_auto_increment.sql"));
    assert_eq!(o.candidates, vec![Dialect::MySql]);
    assert_eq!(o.dialect, Dialect::MySql);
}

#[test]
fn backticks_and_question_marks_narrow_detection_to_mysql_and_sqlite() {
    let o = parse_detecting(&fixture("backticks_and_placeholders.sql"));
    assert_eq!(o.candidates, vec![Dialect::MySql, Dialect::Sqlite]);
    assert!(!parse(
        &fixture("backticks_and_placeholders.sql"),
        Dialect::Postgres
    )
    .is_complete());
}

#[test]
fn malformed_fixture_reports_each_bad_statement_and_keeps_going() {
    let o = parse(&fixture("malformed.sql"), Dialect::Postgres);
    let lines: Vec<u32> = o.diagnostics.iter().map(|d| d.line).collect();
    assert_eq!(lines, vec![3, 5]);
    assert_eq!(o.statements.len(), 2);
    assert!(!o.is_complete());
}

#[test]
fn stacked_statements_are_visible_as_separate_statements() {
    let o = parse(&fixture("multi_statement.sql"), Dialect::Postgres);
    assert!(o.is_complete());
    assert_eq!(o.statements.len(), 2);
    assert_eq!(o.statements[0].line, o.statements[1].line);
}

#[test]
fn unsupported_syntax_is_never_silently_complete() {
    let sql = fixture("unsupported_syntax.sql");
    for d in Dialect::ALL {
        let o = parse(&sql, d);
        assert!(!o.is_complete(), "{d} unexpectedly accepted it");
        assert!(o.statements.is_empty());
    }
}

#[test]
fn byte_order_mark_does_not_break_parsing() {
    // read_source_text strips the BOM; this documents why that matters.
    let with_bom = "\u{feff}SELECT 1;";
    assert!(!parse(with_bom, Dialect::Postgres).is_complete());
    assert!(parse(with_bom.trim_start_matches('\u{feff}'), Dialect::Postgres).is_complete());
}
