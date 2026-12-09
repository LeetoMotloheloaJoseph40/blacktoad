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

#[test]
fn scan_never_claims_a_clean_result_while_analysis_is_missing() {
    let o = bin()
        .arg("scan")
        .arg("--path")
        .arg(fixtures())
        .args(["--dialect", "postgres"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    let out = stdout(&o);
    assert!(out.contains("SQL files:    2"), "{out}");
    assert!(out.contains("Python files: 2"), "{out}");
    assert!(!out.to_lowercase().contains("no findings"));
    assert!(stderr(&o).contains("not implemented"));
}

#[test]
fn scan_json_reports_unavailable_status() {
    let o = bin()
        .arg("scan")
        .arg("--path")
        .arg(fixtures())
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["status"], "analysis_unavailable");
    assert_eq!(v["files"].as_array().unwrap().len(), 4);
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
