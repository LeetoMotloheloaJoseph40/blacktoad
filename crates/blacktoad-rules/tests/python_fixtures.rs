//! Python rules against real fixtures, using the real Python helper.
//! Set BLACKTOAD_REQUIRE_PYTHON=1 (CI does) to fail instead of skip when no
//! Python 3.8+ interpreter is installed.

use std::fs;
use std::path::PathBuf;

use blacktoad_core::{Confidence, Dialect, Finding, Severity};
use blacktoad_python::{AnalyzeError, PythonAnalyzer};
use blacktoad_rules::{analyse_python, PythonOutcome};

fn python_available() -> bool {
    if blacktoad_python::discover(None).is_ok() {
        return true;
    }
    assert!(
        std::env::var_os("BLACKTOAD_REQUIRE_PYTHON").is_none(),
        "BLACKTOAD_REQUIRE_PYTHON is set but no Python 3.8+ was found"
    );
    eprintln!("skipped: no Python 3.8+ on this machine");
    false
}

fn analyse_with(name: &str, dialect: Option<Dialect>) -> Option<PythonOutcome> {
    analyse_safe(name, dialect, &[])
}

fn analyse_safe(name: &str, dialect: Option<Dialect>, safe: &[&str]) -> Option<PythonOutcome> {
    if !python_available() {
        return None;
    }
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/python")
        .join(name);
    let src = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let analysis = PythonAnalyzer::new(None)
        .with_safe_functions(safe.iter().map(|s| s.to_string()).collect())
        .analyze(name, &src)
        .expect("analysis failed");
    Some(analyse_python(name, &src, &analysis, dialect))
}

fn ids(o: &PythonOutcome) -> Vec<(&str, u32)> {
    o.findings
        .iter()
        .map(|f| (f.rule_id.as_str(), f.line))
        .collect()
}

fn only(o: &PythonOutcome) -> &Finding {
    assert_eq!(o.findings.len(), 1, "{:?}", ids(o));
    &o.findings[0]
}

macro_rules! fixture {
    ($name:expr) => {
        match analyse_with($name, None) {
            Some(o) => o,
            None => return,
        }
    };
}

#[test]
fn bt_sql_001_fstring_with_parameter_value() {
    let o = fixture!("unsafe_fstring.py");
    let f = only(&o);
    assert_eq!((f.rule_id.as_str(), f.line), ("BT-SQL-001", 3));
    assert_eq!(
        (f.severity, f.confidence),
        (Severity::High, Confidence::Medium)
    );
    assert!(f.evidence.contains("name") && f.evidence.contains("f-string"));
    assert_eq!(f.dialect, None);
}

#[test]
fn bt_sql_001_format_and_percent() {
    let o = fixture!("unsafe_format_and_percent.py");
    assert_eq!(ids(&o), vec![("BT-SQL-001", 3), ("BT-SQL-001", 7)]);
}

#[test]
fn bt_sql_001_request_input_is_high_confidence() {
    let o = fixture!("request_input.py");
    let f = only(&o);
    assert_eq!(
        (f.rule_id.as_str(), f.confidence),
        ("BT-SQL-001", Confidence::High)
    );
}

#[test]
fn bt_sql_002_concatenation_directly_and_through_a_variable() {
    let o = fixture!("unsafe_concat.py");
    assert_eq!(ids(&o), vec![("BT-SQL-002", 3)]);
    let o = fixture!("incremental_param.py");
    assert_eq!(ids(&o), vec![("BT-SQL-002", 6)]);
}

#[test]
fn bt_sql_006_unchecked_identifier_is_flagged() {
    let o = fixture!("identifier_unsafe.py");
    let f = only(&o);
    assert_eq!(
        (f.rule_id.as_str(), f.severity),
        ("BT-SQL-006", Severity::High)
    );
}

#[test]
fn bt_sql_006_allowlisted_and_mapped_identifiers_are_not_flagged() {
    let o = fixture!("identifier_allowlist.py");
    assert!(o.findings.is_empty(), "{:?}", ids(&o));
    assert_eq!(o.execution_sites, 2);
}

#[test]
fn bt_sql_007_mismatched_placeholders() {
    let o = fixture!("placeholder_mismatch.py");
    assert_eq!(
        ids(&o),
        vec![("BT-SQL-007", 3), ("BT-SQL-007", 7), ("BT-SQL-007", 11)]
    );
    assert!(o.findings[0]
        .evidence
        .contains("2 placeholders but 1 parameter passed"));
    assert!(o.findings[1].evidence.contains("`b`"));
    assert!(o.findings[2].evidence.contains("no parameters"));
}

#[test]
fn bt_sql_007_matching_placeholders_are_not_flagged() {
    let o = fixture!("placeholder_ok.py");
    assert!(o.findings.is_empty(), "{:?}", ids(&o));
    assert_eq!(o.execution_sites, 4);
}

#[test]
fn bt_sql_008_value_of_unknown_origin_is_low_confidence() {
    let o = fixture!("unknown_origin.py");
    let f = only(&o);
    assert_eq!(
        (f.rule_id.as_str(), f.confidence),
        ("BT-SQL-008", Confidence::Low)
    );
}

#[test]
fn bt_sql_009_incremental_construction_and_unresolved_query() {
    let o = fixture!("incremental_unknown.py");
    let f = only(&o);
    assert_eq!(
        (f.rule_id.as_str(), f.severity, f.line),
        ("BT-SQL-009", Severity::Medium, 6)
    );
    let o = fixture!("unresolved_query.py");
    let f = only(&o);
    assert_eq!(
        (f.rule_id.as_str(), f.severity),
        ("BT-SQL-009", Severity::Info)
    );
}

#[test]
fn safe_code_has_no_findings() {
    for name in [
        "safe_parameterised.py",
        "safe_casts_and_constants.py",
        "non_sql_execute.py",
    ] {
        let o = fixture!(name);
        assert!(o.findings.is_empty(), "{name}: {:?}", ids(&o));
        assert_eq!(o.unparsed_sql, 0);
    }
}

#[test]
fn sql_rules_apply_to_literal_queries() {
    let o = fixture!("stacked_literal.py");
    let f = only(&o);
    assert_eq!(
        (f.rule_id.as_str(), f.line, f.confidence),
        ("BT-SQL-005", 3, Confidence::High)
    );
    assert!(f.dialect.is_some());
    let o = fixture!("tautology_literal.py");
    assert_eq!(ids(&o), vec![("BT-SQL-004", 3)]);
}

#[test]
fn executescript_with_several_statements_is_not_flagged() {
    let o = fixture!("stacked_literal.py");
    assert!(o.findings.iter().all(|f| f.line != 7));
}

#[test]
fn unreadable_literal_sql_is_reported_and_counted() {
    let o = fixture!("unparsed_literal.py");
    assert_eq!(ids(&o), vec![("BT-SQL-010", 3)]);
    assert_eq!(o.unparsed_sql, 1);
}

#[test]
fn explicit_dialect_is_reported_on_findings() {
    let o = analyse_with("tautology_literal.py", Some(Dialect::MySql));
    if let Some(o) = o {
        assert_eq!(only(&o).dialect, Some(Dialect::MySql));
    }
}

#[test]
fn invalid_python_is_a_syntax_error_not_a_clean_file() {
    if !python_available() {
        return;
    }
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/python/syntax_error.py");
    let src = fs::read_to_string(path).unwrap();
    let err = PythonAnalyzer::new(None)
        .analyze("syntax_error.py", &src)
        .unwrap_err();
    assert!(
        matches!(err, AnalyzeError::Syntax { line: 2, .. }),
        "{err:?}"
    );
}

#[test]
fn every_python_finding_has_all_required_fields() {
    let mut all = Vec::new();
    for name in [
        "unsafe_fstring.py",
        "identifier_unsafe.py",
        "placeholder_mismatch.py",
        "unknown_origin.py",
        "unresolved_query.py",
    ] {
        match analyse_with(name, None) {
            Some(o) => all.extend(o.findings),
            None => return,
        }
    }
    assert!(all.len() >= 5);
    for f in &all {
        assert!(!f.title.is_empty() && !f.evidence.is_empty());
        assert!(!f.explanation.is_empty() && !f.remediation.is_empty());
        assert!(!f.limitations.is_empty() && f.line >= 1);
        assert_eq!(
            blacktoad_core::rules::find(&f.rule_id).unwrap().title,
            f.title
        );
    }
}

#[test]
fn every_reaching_assignment_is_checked_not_just_the_last() {
    let o = fixture!("reaching_assignments.py");
    assert_eq!(ids(&o), vec![("BT-SQL-002", 7)]);
}

#[test]
fn configured_safe_function_silences_the_finding_and_unconfigured_does_not() {
    let o = fixture!("safe_function_config.py");
    let f = only(&o);
    assert_eq!(
        (f.rule_id.as_str(), f.confidence),
        ("BT-SQL-008", Confidence::Low)
    );
    let Some(o) = analyse_safe("safe_function_config.py", None, &["clean"]) else {
        return;
    };
    assert!(o.findings.is_empty(), "{:?}", ids(&o));
}

#[test]
fn request_data_from_a_caller_in_the_file_raises_confidence() {
    let o = fixture!("callers_request.py");
    let f = only(&o);
    assert_eq!((f.rule_id.as_str(), f.line), ("BT-SQL-001", 3));
    assert_eq!(
        (f.severity, f.confidence),
        (Severity::High, Confidence::High)
    );
    assert!(f
        .explanation
        .contains("Callers in this file pass request data"));
}

#[test]
fn constant_only_callers_demote_the_finding_to_information() {
    let o = fixture!("callers_constant.py");
    let f = only(&o);
    assert_eq!(
        (f.rule_id.as_str(), f.severity),
        ("BT-SQL-008", Severity::Info)
    );
    assert!(f
        .explanation
        .contains("callers in other files are not visible"));
}

#[test]
fn a_function_without_visible_callers_keeps_its_original_confidence() {
    let o = fixture!("unsafe_fstring.py");
    assert_eq!(only(&o).confidence, Confidence::Medium);
}
