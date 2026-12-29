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
    assert_eq!(v["rules"].as_array().unwrap().len(), 19);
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

fn python_available() -> bool {
    let tries: [(&str, &[&str]); 3] = [("python3", &[]), ("python", &[]), ("py", &["-3"])];
    for (prog, args) in tries {
        let ok = Command::new(prog)
            .args(args)
            .args([
                "-c",
                "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)",
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            return true;
        }
    }
    assert!(
        std::env::var_os("BLACKTOAD_REQUIRE_PYTHON").is_none(),
        "BLACKTOAD_REQUIRE_PYTHON is set but no Python 3.8+ was found"
    );
    eprintln!("skipped: no Python 3.8+ on this machine");
    false
}

#[test]
fn python_file_is_analysed_and_reports_findings() {
    if !python_available() {
        return;
    }
    let f = fixtures().join("python/unsafe_fstring.py");
    let o = bin().arg("scan").arg("--file").arg(f).output().unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", stdout(&o));
    let out = stdout(&o);
    assert!(
        out.contains("analysed; 1 SQL execution call; complete"),
        "{out}"
    );
    assert!(out.contains("BT-SQL-001"), "{out}");
    assert!(out.contains("unsafe_fstring.py:3"), "{out}");
}

#[test]
fn safe_python_file_is_clean() {
    if !python_available() {
        return;
    }
    let f = fixtures().join("python/safe_parameterised.py");
    let o = bin().arg("scan").arg("--file").arg(f).output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    assert!(stdout(&o).contains("CLEAN"));
}

#[test]
fn invalid_python_is_skipped_with_a_reason_never_clean() {
    if !python_available() {
        return;
    }
    let f = fixtures().join("python/syntax_error.py");
    let o = bin().arg("scan").arg("--file").arg(f).output().unwrap();
    assert_eq!(o.status.code(), Some(4), "{}", stdout(&o));
    let out = stdout(&o);
    assert!(
        out.contains("skipped") && out.contains("syntax error"),
        "{out}"
    );
    assert!(out.contains("INCOMPLETE") && !out.contains("CLEAN"));
}

#[test]
fn missing_python_makes_the_scan_incomplete_with_a_clear_reason() {
    let f = fixtures().join("python/unsafe_fstring.py");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--python", "definitely-not-python-xyz"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(4), "{}", stdout(&o));
    let out = stdout(&o);
    assert!(out.contains("not analysed"), "{out}");
    assert!(out.contains("could not be run"), "{out}");
    assert!(!out.contains("CLEAN"));
}

#[test]
fn python_environment_variable_is_honoured() {
    let f = fixtures().join("python/safe_parameterised.py");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .env("BLACKTOAD_PYTHON", "definitely-not-python-xyz")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
}

#[test]
fn sql_scans_do_not_need_python() {
    let f = fixtures().join("sql/safe_parameterised.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args([
            "--dialect",
            "postgres",
            "--python",
            "definitely-not-python-xyz",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
}

#[test]
fn json_output_includes_python_findings_and_state() {
    if !python_available() {
        return;
    }
    let f = fixtures().join("python/placeholder_mismatch.py");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--format", "json"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["files"][0]["outcome"]["state"], "python_analysed");
    assert_eq!(v["files"][0]["outcome"]["execution_sites"], 3);
    assert_eq!(v["summary"]["findings"], 3);
    assert_eq!(v["findings"][0]["rule_id"], "BT-SQL-007");
}

#[test]
fn directory_scan_covers_sql_and_python_findings() {
    if !python_available() {
        return;
    }
    let o = bin()
        .arg("scan")
        .arg("--path")
        .arg(fixtures())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let out = stdout(&o);
    for rule in [
        "BT-SQL-001",
        "BT-SQL-002",
        "BT-SQL-006",
        "BT-SQL-007",
        "BT-SQL-008",
        "BT-SQL-009",
    ] {
        assert!(out.contains(rule), "missing {rule}");
    }
}

#[test]
fn rules_list_shows_every_rule_implemented() {
    let o = bin()
        .args(["rules", "list", "--color", "never"])
        .output()
        .unwrap();
    assert!(
        stdout(&o).contains("19 rules catalogued, 19 implemented"),
        "{}",
        stdout(&o)
    );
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
fn audit_connection_failure_is_an_error_and_never_shows_the_password() {
    let o = bin()
        .args([
            "audit",
            "--database",
            "postgres",
            "--url",
            "postgres://u:hunter2@127.0.0.1:1/db",
        ])
        .env_remove("BLACKTOAD_DATABASE_URL")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("cannot connect"), "{}", stderr(&o));
    assert!(!stdout(&o).contains("hunter2") && !stderr(&o).contains("hunter2"));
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
fn audit_reads_url_from_environment_and_scrubs_it_from_errors() {
    let o = bin()
        .args(["audit", "--database", "mysql"])
        .env(
            "BLACKTOAD_DATABASE_URL",
            "mysql://u:envsecret@127.0.0.1:1/db",
        )
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("cannot connect"), "{}", stderr(&o));
    assert!(!stdout(&o).contains("envsecret") && !stderr(&o).contains("envsecret"));
}

#[test]
fn audit_missing_sqlite_file_is_rejected() {
    let o = bin()
        .args(["audit", "--database", "sqlite", "--url", "no/such/app.db"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn configured_safe_function_is_trusted_and_the_config_is_shown() {
    if !python_available() {
        return;
    }
    let f = fixtures().join("python/safe_function_config.py");
    let without = bin().arg("scan").arg("--file").arg(&f).output().unwrap();
    assert_eq!(without.status.code(), Some(1), "{}", stdout(&without));
    assert!(stdout(&without).contains("BT-SQL-008"));

    let cfg = temp_file("safe.toml", b"[python]\nsafe_functions = [\"clean\"]\n");
    let with = bin()
        .arg("scan")
        .arg("--file")
        .arg(&f)
        .arg("--config")
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(with.status.code(), Some(0), "{}", stdout(&with));
    let out = stdout(&with);
    assert!(
        out.contains("Configuration") && out.contains("safe functions: clean"),
        "{out}"
    );
    assert!(out.contains("CLEAN"));
}

#[test]
fn blacktoad_toml_in_the_working_directory_is_picked_up() {
    if !python_available() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("blacktoad-cwd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("blacktoad.toml"),
        "[python]\nsafe_functions = [\"clean\"]\n",
    )
    .unwrap();
    let f = fixtures().join("python/safe_function_config.py");
    let o = bin()
        .current_dir(&dir)
        .arg("scan")
        .arg("--file")
        .arg(f)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    assert!(stdout(&o).contains("blacktoad.toml"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_config_is_a_clear_error_and_nothing_is_scanned() {
    let cfg = temp_file("bad.toml", b"[python]\nsafe_function = [\"x\"]\n");
    let f = fixtures().join("sql/safe_parameterised.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .arg("--config")
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(
        stderr(&o).contains("invalid configuration"),
        "{}",
        stderr(&o)
    );
    assert!(!stdout(&o).contains("Result:"));
}

#[test]
fn missing_explicit_config_file_is_an_error() {
    let f = fixtures().join("sql/safe_parameterised.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .args(["--config", "no-such-config.toml"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("no-such-config.toml"));
}

#[test]
fn json_reports_the_configuration_used() {
    let cfg = temp_file("json.toml", b"[python]\nsafe_functions = [\"clean\"]\n");
    let f = fixtures().join("sql/safe_parameterised.sql");
    let o = bin()
        .arg("scan")
        .arg("--file")
        .arg(f)
        .arg("--config")
        .arg(&cfg)
        .args(["--format", "json", "--dialect", "postgres"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["config"]["python"]["safe_functions"][0], "clean");
}

// ------------------------------------------------------------------ audit CLI

fn sqlite_file(name: &str, setup: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("blacktoad-cli-db-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    let _ = std::fs::remove_file(&path);
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(setup).unwrap();
    drop(conn);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

fn audit_sqlite(path: &std::path::Path) -> Command {
    let mut c = bin();
    c.args(["audit", "--database", "sqlite", "--url"])
        .arg(path)
        .env_remove("BLACKTOAD_DATABASE_URL");
    c
}

#[test]
fn audit_of_a_clean_sqlite_file_explains_every_check_and_exits_zero() {
    let db = sqlite_file("clean.db", "CREATE TABLE notes (id INTEGER, body TEXT);");
    let o = audit_sqlite(&db).output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    let out = stdout(&o);
    assert!(
        out.contains("read-only") && out.contains("no table data is read"),
        "{out}"
    );
    assert!(out.contains("[not applicable] BT-DB-001"), "{out}");
    assert!(out.contains("reads: "), "{out}");
    assert!(out.contains("CLEAN"), "{out}");
    assert!(!out.contains("INCOMPLETE"));
}

#[test]
fn audit_info_findings_respect_fail_on() {
    let db = sqlite_file(
        "secrets.db",
        "CREATE TABLE users (id INTEGER, password TEXT);",
    );
    let default = audit_sqlite(&db).output().unwrap();
    assert_eq!(
        default.status.code(),
        Some(0),
        "Info is below the default threshold"
    );
    assert!(stdout(&default).contains("BT-DB-008"));
    let strict = audit_sqlite(&db)
        .args(["--fail-on", "info"])
        .output()
        .unwrap();
    assert_eq!(strict.status.code(), Some(1));
}

#[cfg(unix)]
#[test]
fn audit_flags_a_world_readable_database_file() {
    use std::os::unix::fs::PermissionsExt;
    let db = sqlite_file("open.db", "CREATE TABLE t (id INTEGER);");
    std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
    let o = audit_sqlite(&db).output().unwrap();
    assert_eq!(o.status.code(), Some(1), "{}", stdout(&o));
    assert!(stdout(&o).contains("BT-DB-009") && stdout(&o).contains("0644"));
}

#[test]
fn audit_json_has_checks_findings_status_and_exit_code() {
    let db = sqlite_file(
        "json.db",
        "CREATE TABLE users (id INTEGER, api_token TEXT);",
    );
    let o = audit_sqlite(&db)
        .args(["--format", "json"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["command"], "audit");
    assert_eq!(v["database"], "sqlite");
    assert_eq!(v["status"], "clean");
    assert_eq!(v["exit_code"], 0);
    assert!(v["checks"].as_array().unwrap().len() >= 5);
    assert_eq!(v["findings"][0]["rule_id"], "BT-DB-008");
    assert_eq!(v["findings"][0]["line"], 0);
}

#[test]
fn audit_rejects_a_file_that_is_not_a_database() {
    let path = temp_file("plain.db", b"just some text, not a database at all......");
    let o = audit_sqlite(&path).output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(
        stderr(&o).contains("not a SQLite database") || stderr(&o).contains("not readable"),
        "{}",
        stderr(&o)
    );
}

fn live_addr(var: &str) -> Option<String> {
    match std::env::var(var) {
        Ok(v) if !v.is_empty() => Some(v),
        _ => {
            assert!(
                std::env::var_os("BLACKTOAD_REQUIRE_DATABASES").is_none(),
                "BLACKTOAD_REQUIRE_DATABASES is set but {var} is not"
            );
            eprintln!("skipped: {var} is not set");
            None
        }
    }
}

#[test]
fn audit_postgres_end_to_end_never_prints_the_password() {
    let Some(addr) = live_addr("BLACKTOAD_TEST_POSTGRES_ADDR") else {
        return;
    };
    let url = format!("postgres://bt_readonly:readonly_pw@{addr}/bt_test");
    let o = bin()
        .args(["audit", "--database", "postgres", "--url", &url])
        .args(["--accept-invalid-certs", "--allow-plaintext"])
        .env_remove("BLACKTOAD_DATABASE_URL")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1), "{}{}", stdout(&o), stderr(&o));
    let out = stdout(&o);
    for rule in [
        "BT-DB-002",
        "BT-DB-005",
        "BT-DB-006",
        "BT-SQL-003",
        "BT-DB-008",
    ] {
        assert!(out.contains(rule), "missing {rule}");
    }
    assert!(out.contains("bt_readonly:****@"));
    assert!(!out.contains("readonly_pw") && !stderr(&o).contains("readonly_pw"));
}

#[test]
fn audit_mysql_reports_skipped_checks_as_incomplete_not_clean() {
    let Some(addr) = live_addr("BLACKTOAD_TEST_MYSQL_ADDR") else {
        return;
    };
    let url = format!("mysql://bt_readonly:readonly_pw@{addr}/bt_test");
    let run = |extra: &[&str]| {
        bin()
            .args([
                "audit",
                "--database",
                "mysql",
                "--url",
                &url,
                "--accept-invalid-certs",
            ])
            .args(extra)
            .env_remove("BLACKTOAD_DATABASE_URL")
            .output()
            .unwrap()
    };
    // The account cannot read mysql.user, so that check is SKIPPED. With nothing
    // above the threshold the result is INCOMPLETE (exit 4), never CLEAN.
    let o = run(&["--fail-on", "critical"]);
    assert_eq!(o.status.code(), Some(4), "{}{}", stdout(&o), stderr(&o));
    let out = stdout(&o);
    assert!(
        out.contains("[SKIPPED] BT-DB-005") && out.contains("INCOMPLETE"),
        "{out}"
    );
    assert!(!out.contains("CLEAN"));
    // At the default threshold the findings win (exit 1).
    assert_eq!(run(&[]).status.code(), Some(1));
}
