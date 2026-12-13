use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_blacktoad"))
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn version_command_succeeds() {
    let o = bin().arg("version").output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert!(stdout(&o).contains(env!("CARGO_PKG_VERSION")));
    assert!(stdout(&o).contains("Inspect. Analyse. Secure."));
}

#[test]
fn version_flag_succeeds() {
    let o = bin().arg("--version").output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert!(stdout(&o).starts_with("blacktoad "));
}

#[test]
fn rules_list_shows_all_ten_rules() {
    let o = bin().args(["rules", "list"]).output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    let out = stdout(&o);
    for i in 1..=10 {
        assert!(out.contains(&format!("BT-SQL-{i:03}")), "missing rule {i}");
    }
}

#[test]
fn rules_list_json_is_valid() {
    let o = bin()
        .args(["rules", "list", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["rules"].as_array().unwrap().len(), 10);
}

#[test]
fn piped_output_has_no_colour_codes_by_default() {
    let o = bin().args(["rules", "list"]).output().unwrap();
    assert!(!stdout(&o).contains('\x1b'));
}

#[test]
fn scan_requires_file_or_path() {
    let o = bin().arg("scan").output().unwrap();
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn scan_rejects_file_and_path_together() {
    let o = bin()
        .args(["scan", "--file", "a.sql", "--path", "."])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn scan_missing_file_is_a_clear_error() {
    let o = bin()
        .args(["scan", "--file", "does-not-exist.sql"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("error:"));
    assert!(stderr(&o).contains("does-not-exist.sql"));
}

#[test]
fn scan_unsupported_extension_is_rejected() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(manifest)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("unsupported file type"));
}

fn count_files(dir: &std::path::Path, ext: &str) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| {
            let p = e.path();
            if p.is_dir() {
                count_files(&p, ext)
            } else {
                usize::from(p.extension().and_then(|x| x.to_str()) == Some(ext))
            }
        })
        .sum()
}

fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("blacktoad-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

#[test]
fn scan_of_fixture_directory_reports_findings_with_exit_code_1() {
    let o = bin()
        .arg("scan")
        .arg("--path")
        .arg(fixtures())
        .args(["--dialect", "postgres"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", stdout(&o));
    let out = stdout(&o);
    let sql = count_files(&fixtures(), "sql");
    let py = count_files(&fixtures(), "py");
    assert!(out.contains(&format!("SQL files:    {sql}")), "{out}");
    assert!(out.contains(&format!("Python files: {py}")), "{out}");
    for rule in ["BT-SQL-003", "BT-SQL-004", "BT-SQL-005", "BT-SQL-010"] {
        assert!(out.contains(rule), "missing {rule}: {out}");
    }
    assert!(out.contains("FINDINGS"));
    assert!(!out.contains("CLEAN"));
}

#[test]
fn clean_sql_file_exits_zero() {
    let f = fixtures().join("sql/safe_parameterised.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--dialect", "postgres"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    assert!(stdout(&o).contains("CLEAN"));
}

#[test]
fn unparseable_sql_is_incomplete_exit_4_never_clean() {
    for name in ["malformed.sql", "unsupported_syntax.sql"] {
        let f = fixtures().join("sql").join(name);
        let o = bin()
            .arg("scan")
            .arg("--file")
            .arg(f)
            .args(["--dialect", "postgres"])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(4), "{name}: {}", stdout(&o));
        let out = stdout(&o);
        assert!(out.contains("BT-SQL-010"), "{out}");
        assert!(
            out.contains("INCOMPLETE") && !out.contains("CLEAN"),
            "{out}"
        );
    }
}

#[test]
fn fail_on_info_turns_info_findings_into_exit_1() {
    let f = fixtures().join("sql/malformed.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--dialect", "postgres", "--fail-on", "info"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn fail_on_critical_ignores_medium_findings() {
    let f = fixtures().join("sql/tautology.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--dialect", "postgres", "--fail-on", "critical"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert!(stdout(&o).contains("BT-SQL-004"));
}

#[test]
fn python_only_scan_is_incomplete_until_python_analysis_exists() {
    let f = fixtures().join("python/unsafe_fstring.py");
    let o = bin().arg("scan").arg("--file").arg(f).output().unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert!(stdout(&o).contains("not analysed"));
}

#[test]
fn scan_json_reports_status_summary_and_every_file() {
    let o = bin()
        .arg("scan")
        .arg("--path")
        .arg(fixtures())
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["status"], "findings");
    assert_eq!(v["exit_code"], 1);
    let expected = count_files(&fixtures(), "sql") + count_files(&fixtures(), "py");
    assert_eq!(v["files"].as_array().unwrap().len(), expected);
    assert!(v["summary"]["findings"].as_u64().unwrap() >= 4);
    let first = &v["findings"][0];
    for key in [
        "rule_id",
        "title",
        "severity",
        "confidence",
        "file",
        "line",
        "dialect",
        "evidence",
        "explanation",
        "remediation",
        "limitations",
    ] {
        assert!(first.get(key).is_some(), "finding is missing {key}");
    }
}

#[test]
fn scan_json_of_incomplete_scan_is_not_clean() {
    let f = fixtures().join("sql/malformed.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--dialect", "postgres", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["status"], "incomplete");
}

#[test]
fn scan_parses_sql_and_counts_statements() {
    let f = fixtures().join("sql/multi_statement.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--dialect", "postgres"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let out = stdout(&o);
    assert!(out.contains("2 statements"), "{out}");
    assert!(out.contains("postgres, explicit"), "{out}");
    assert!(out.contains("BT-SQL-005"), "{out}");
}

#[test]
fn scan_reports_syntax_errors_with_file_and_line() {
    let f = fixtures().join("sql/malformed.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--dialect", "postgres"])
        .output()
        .unwrap();
    let out = stdout(&o);
    assert!(out.contains("INCOMPLETE (2 diagnostics)"), "{out}");
    assert!(out.contains("malformed.sql:3:"), "{out}");
    assert!(out.contains("malformed.sql:5:"), "{out}");
}

#[test]
fn scan_never_treats_unsupported_syntax_as_complete() {
    let f = fixtures().join("sql/unsupported_syntax.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--dialect", "sqlite"])
        .output()
        .unwrap();
    let out = stdout(&o);
    assert!(out.contains("INCOMPLETE"), "{out}");
    assert!(out.contains("0 fully parsed, 1 incomplete"), "{out}");
}

#[test]
fn scan_detects_dialect_when_none_given() {
    let f = fixtures().join("sql/postgres_function.sql");
    let o = bin().arg("scan").arg("--file").arg(f).output().unwrap();
    let out = stdout(&o);
    assert!(
        out.contains("postgres, detected; valid in: postgres"),
        "{out}"
    );
}

#[test]
fn scan_json_contains_parse_summary_with_diagnostics() {
    let f = fixtures().join("sql/malformed.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--dialect", "postgres", "--format", "json"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    let outcome = &v["files"][0]["outcome"];
    assert_eq!(outcome["state"], "parsed");
    assert_eq!(outcome["statements"], 2);
    assert_eq!(outcome["diagnostics"].as_array().unwrap().len(), 2);
    assert_eq!(outcome["diagnostics"][0]["line"], 3);
}

#[test]
fn scan_handles_utf8_bom_files() {
    let f = temp_file("bom.sql", b"\xEF\xBB\xBFSELECT 1;");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(&f)
        .args(["--dialect", "postgres"])
        .output()
        .unwrap();
    assert!(stdout(&o).contains("1 statement;"), "{}", stdout(&o));
    assert!(!stdout(&o).contains("INCOMPLETE"));
}

#[test]
fn scan_skips_invalid_utf8_with_a_reason() {
    let f = temp_file("bad-bytes.sql", &[b'S', 0xC3, 0x28]);
    let o = bin().arg("scan").arg("--file").arg(&f).output().unwrap();
    assert!(stdout(&o).contains("skipped"), "{}", stdout(&o));
    assert!(stdout(&o).contains("UTF-8"));
}

#[test]
fn scan_says_python_is_not_analysed_yet() {
    let f = fixtures().join("python/unsafe_fstring.py");
    let o = bin().arg("scan").arg("--file").arg(f).output().unwrap();
    assert!(stdout(&o).contains("not analysed"), "{}", stdout(&o));
}

#[test]
fn audit_redacts_password_everywhere() {
    let o = bin()
        .args([
            "audit",
            "--database",
            "postgres",
            "--url",
            "postgres://u:hunter2@h/db",
        ])
        .env_remove("BLACKTOAD_DATABASE_URL")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(!stdout(&o).contains("hunter2"));
    assert!(!stderr(&o).contains("hunter2"));
    assert!(stdout(&o).contains("u:****@h/db"));
}

#[test]
fn audit_rejects_scheme_mismatch_without_leaking() {
    let o = bin()
        .args([
            "audit",
            "--database",
            "postgres",
            "--url",
            "mysql://u:hunter2@h/db",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(!stderr(&o).contains("hunter2"));
}

#[test]
fn audit_reads_url_from_environment() {
    let o = bin()
        .args(["audit", "--database", "mysql"])
        .env("BLACKTOAD_DATABASE_URL", "mysql://u:envsecret@h/db")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    assert!(!stdout(&o).contains("envsecret"));
}

#[test]
fn audit_missing_sqlite_file_is_rejected() {
    let o = bin()
        .args(["audit", "--database", "sqlite", "--url", "no/such/app.db"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
}
