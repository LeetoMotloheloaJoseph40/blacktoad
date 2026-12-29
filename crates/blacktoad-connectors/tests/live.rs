//! Audits against real databases.
//!
//! PostgreSQL and MySQL tests need servers prepared with
//! `tests/database/postgres_setup.sql` and `mysql_setup.sql`, and run only when
//! `BLACKTOAD_TEST_POSTGRES_ADDR` / `BLACKTOAD_TEST_MYSQL_ADDR` (host:port) are
//! set. CI sets them and also sets `BLACKTOAD_REQUIRE_DATABASES=1`, so a missing
//! server fails the build instead of silently skipping. SQLite tests always run.

use blacktoad_connectors::{audit, AuditOptions};
use blacktoad_core::audit::{AuditReport, CheckStatus};
use blacktoad_core::scan::ScanStatus;
use blacktoad_core::{Dialect, Severity};

const LENIENT: AuditOptions = AuditOptions {
    accept_invalid_certs: true,
    allow_plaintext: true,
};

fn addr(var: &str) -> Option<String> {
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

macro_rules! need {
    ($var:expr) => {
        match addr($var) {
            Some(a) => a,
            None => return,
        }
    };
}

fn rule_ids(r: &AuditReport) -> Vec<&str> {
    r.findings.iter().map(|f| f.rule_id.as_str()).collect()
}

fn count(r: &AuditReport, id: &str) -> usize {
    r.findings.iter().filter(|f| f.rule_id == id).count()
}

fn status_of<'a>(r: &'a AuditReport, rule: &str) -> &'a CheckStatus {
    &r.checks
        .iter()
        .find(|c| c.rule_id == rule)
        .unwrap_or_else(|| panic!("no check for {rule}"))
        .status
}

fn no_secret_anywhere(r: &AuditReport, secret: &str) {
    let json = serde_json::to_string(r).unwrap();
    assert!(!json.contains(secret), "secret leaked into the report");
}

// ------------------------------------------------------------------ PostgreSQL

fn pg_url(addr: &str, user: &str, password: &str, extra: &str) -> String {
    format!("postgres://{user}:{password}@{addr}/bt_test{extra}")
}

#[test]
fn postgres_readonly_account_audit_finds_the_planted_problems() {
    let a = need!("BLACKTOAD_TEST_POSTGRES_ADDR");
    let r = audit(
        Dialect::Postgres,
        &pg_url(&a, "bt_readonly", "readonly_pw", ""),
        &LENIENT,
    )
    .unwrap();
    assert_eq!(r.account, "bt_readonly");
    assert!(r.server_version.starts_with(|c: char| c.is_ascii_digit()));
    // Every check ran: a read-only account can read all the catalogs used.
    assert!(
        r.checks.iter().all(|c| !c.is_incomplete()),
        "{:?}",
        r.checks
    );

    // PUBLIC can write audit_log, so even a read-only role can write it.
    assert_eq!(count(&r, "BT-DB-002"), 1);
    assert_eq!(
        r.findings
            .iter()
            .find(|f| f.rule_id == "BT-DB-002")
            .unwrap()
            .severity,
        Severity::Medium
    );
    // PUBLIC-writable table and PUBLIC CREATE on schema public.
    assert_eq!(count(&r, "BT-DB-005"), 2);
    // Only the SECURITY DEFINER function without a search_path.
    let definers: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule_id == "BT-DB-006")
        .collect();
    assert_eq!(definers.len(), 1);
    assert!(
        definers[0].file.ends_with("#public.unsafe_definer"),
        "{}",
        definers[0].file
    );
    // Dynamic SQL in both PL/pgSQL functions, located by routine and line.
    let dynamic: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule_id == "BT-SQL-003")
        .collect();
    assert_eq!(dynamic.len(), 2, "{:?}", rule_ids(&r));
    assert!(dynamic
        .iter()
        .any(|f| f.file.ends_with("#public.purge_table")));
    assert!(dynamic
        .iter()
        .any(|f| f.file.ends_with("#public.purge_concat")));
    assert!(dynamic.iter().all(|f| f.line >= 1));
    // Sensitive-looking columns, from metadata only.
    let cols = r
        .findings
        .iter()
        .find(|f| f.rule_id == "BT-DB-008")
        .unwrap();
    assert!(cols.evidence.contains("users.password") && cols.evidence.contains("users.api_token"));
    assert!(!cols.evidence.contains("users.email"));
    // The audit never prints or stores the password.
    no_secret_anywhere(&r, "readonly_pw");
    assert!(r.target.contains("bt_readonly:****@"), "{}", r.target);
    assert_eq!(r.status(Severity::High), ScanStatus::Findings);
}

#[test]
fn postgres_superuser_is_a_high_severity_finding() {
    let a = need!("BLACKTOAD_TEST_POSTGRES_ADDR");
    let r = audit(
        Dialect::Postgres,
        &pg_url(&a, "bt_super", "super_pw", ""),
        &LENIENT,
    )
    .unwrap();
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "BT-DB-002")
        .unwrap();
    assert_eq!(f.severity, Severity::High);
    assert!(f.evidence.contains("SUPERUSER"), "{}", f.evidence);
}

#[test]
fn postgres_unencrypted_session_is_reported() {
    let a = need!("BLACKTOAD_TEST_POSTGRES_ADDR");
    let r = audit(
        Dialect::Postgres,
        &pg_url(&a, "bt_readonly", "readonly_pw", "?sslmode=disable"),
        &LENIENT,
    )
    .unwrap();
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "BT-DB-001")
        .expect("BT-DB-001 finding");
    assert!(f.evidence.contains("not encrypted"));
    assert_eq!(
        f.severity,
        Severity::Low,
        "a loopback connection is only low severity"
    );
}

#[test]
fn postgres_connection_errors_never_contain_the_password() {
    let a = need!("BLACKTOAD_TEST_POSTGRES_ADDR");
    let err = audit(
        Dialect::Postgres,
        &pg_url(&a, "bt_readonly", "wr0ng_p4ssword", "?sslmode=disable"),
        &LENIENT,
    )
    .unwrap_err();
    assert!(err.contains("cannot connect"), "{err}");
    assert!(!err.contains("wr0ng_p4ssword"), "{err}");
}

#[test]
fn postgres_default_policy_refuses_a_server_it_cannot_verify() {
    let a = need!("BLACKTOAD_TEST_POSTGRES_ADDR");
    // Strict defaults: TLS required and certificates verified. A test server
    // with a self-signed certificate (or no TLS) must be refused, with a hint.
    let strict = AuditOptions::default();
    match audit(
        Dialect::Postgres,
        &pg_url(&a, "bt_readonly", "readonly_pw", ""),
        &strict,
    ) {
        Err(e) => {
            assert!(
                e.contains("--accept-invalid-certs") || e.contains("--allow-plaintext"),
                "{e}"
            );
            assert!(!e.contains("readonly_pw"));
        }
        Ok(r) => assert!(
            r.checks
                .iter()
                .any(|c| c.rule_id == "BT-DB-001" && matches!(c.status, CheckStatus::Passed)),
            "a strict audit that succeeds must have used verified TLS"
        ),
    }
}

// ----------------------------------------------------------------------- MySQL

fn my_url(addr: &str, user: &str, password: &str) -> String {
    format!("mysql://{user}:{password}@{addr}/bt_test")
}

#[test]
fn mysql_readonly_account_reports_what_it_could_not_read() {
    let a = need!("BLACKTOAD_TEST_MYSQL_ADDR");
    let r = audit(
        Dialect::MySql,
        &my_url(&a, "bt_readonly", "readonly_pw"),
        &LENIENT,
    )
    .unwrap();
    assert!(r.account.starts_with("bt_readonly@"), "{}", r.account);
    // A read-only account cannot read mysql.user: the check is skipped, not passed.
    assert!(
        matches!(status_of(&r, "BT-DB-005"), CheckStatus::Skipped { .. }),
        "{:?}",
        r.checks
    );
    assert_eq!(r.status(Severity::Critical), ScanStatus::Incomplete);
    // It has no write or admin privileges.
    assert_eq!(count(&r, "BT-DB-002"), 0);
    assert!(matches!(status_of(&r, "BT-DB-002"), CheckStatus::Passed));
    // Dynamic SQL in the stored procedure, readable thanks to SHOW_ROUTINE.
    let dynamic: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule_id == "BT-SQL-003")
        .collect();
    assert_eq!(dynamic.len(), 1, "{:?}", rule_ids(&r));
    assert!(
        dynamic[0].file.ends_with("#bt_test.purge_dynamic"),
        "{}",
        dynamic[0].file
    );
    // Sensitive-looking columns.
    let cols = r
        .findings
        .iter()
        .find(|f| f.rule_id == "BT-DB-008")
        .unwrap();
    assert!(cols.evidence.contains("users.password"));
    // TLS is not required by default.
    assert_eq!(count(&r, "BT-DB-003"), 1);
    no_secret_anywhere(&r, "readonly_pw");
}

#[test]
fn mysql_admin_account_is_high_severity_and_can_audit_accounts() {
    let a = need!("BLACKTOAD_TEST_MYSQL_ADDR");
    let r = audit(
        Dialect::MySql,
        &my_url(&a, "bt_admin", "admin_pw"),
        &LENIENT,
    )
    .unwrap();
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "BT-DB-002")
        .unwrap();
    assert_eq!(f.severity, Severity::High);
    // MySQL 8 expands ALL PRIVILEGES into individual privileges in SHOW GRANTS.
    assert!(
        f.evidence.contains("SUPER") && f.evidence.contains("administrative"),
        "{}",
        f.evidence
    );
    assert!(
        r.checks.iter().all(|c| !c.is_incomplete()),
        "{:?}",
        r.checks
    );
    let accounts: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule_id == "BT-DB-005")
        .collect();
    assert_eq!(accounts.len(), 2, "{:?}", rule_ids(&r));
    assert!(accounts
        .iter()
        .any(|f| f.evidence.contains("anonymous") && f.evidence.contains("anonymous.invalid")));
    assert!(accounts
        .iter()
        .any(|f| f.evidence.contains("no password") && f.evidence.contains("bt_nopass")));
    no_secret_anywhere(&r, "admin_pw");
}

#[test]
fn mysql_connection_errors_never_contain_the_password() {
    let a = need!("BLACKTOAD_TEST_MYSQL_ADDR");
    let err = audit(
        Dialect::MySql,
        &my_url(&a, "bt_readonly", "wr0ng_p4ssword"),
        &LENIENT,
    )
    .unwrap_err();
    assert!(err.contains("cannot connect"), "{err}");
    assert!(!err.contains("wr0ng_p4ssword"), "{err}");
}

// ---------------------------------------------------------------------- SQLite

struct TempDb(std::path::PathBuf);

impl TempDb {
    fn new(name: &str, setup: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("blacktoad-audit-{}-{name}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(setup).unwrap();
        drop(conn);
        TempDb(path)
    }
    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
    #[cfg(unix)]
    fn chmod(&self, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn sqlite_audit_reports_sensitive_columns_and_explains_inapplicable_checks() {
    let db = TempDb::new(
        "columns",
        "CREATE TABLE users (id INTEGER, email TEXT, password TEXT, token_hash TEXT);",
    );
    #[cfg(unix)]
    db.chmod(0o600);
    let r = audit(Dialect::Sqlite, db.path(), &AuditOptions::default()).unwrap();
    assert_eq!(r.database, Dialect::Sqlite);
    assert!(r.server_version.starts_with("SQLite 3."));
    assert_eq!(rule_ids(&r), vec!["BT-DB-008"]);
    let cols = &r.findings[0];
    assert!(cols.evidence.contains("users.password") && !cols.evidence.contains("token_hash"));
    assert!(matches!(
        status_of(&r, "BT-DB-001"),
        CheckStatus::NotApplicable { .. }
    ));
    assert!(matches!(
        status_of(&r, "BT-DB-002"),
        CheckStatus::NotApplicable { .. }
    ));
    // Only an Info finding: complete audit, nothing at or above Low.
    assert_eq!(r.status(Severity::Low), ScanStatus::Clean);
}

#[cfg(unix)]
#[test]
fn sqlite_world_readable_file_is_flagged_and_private_file_is_not() {
    let db = TempDb::new("perms", "CREATE TABLE t (id INTEGER);");
    db.chmod(0o644);
    let r = audit(Dialect::Sqlite, db.path(), &AuditOptions::default()).unwrap();
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "BT-DB-009")
        .expect("BT-DB-009");
    assert_eq!(f.severity, Severity::Medium);
    assert!(f.evidence.contains("0644"), "{}", f.evidence);
    db.chmod(0o666);
    let r = audit(Dialect::Sqlite, db.path(), &AuditOptions::default()).unwrap();
    assert_eq!(
        r.findings
            .iter()
            .find(|f| f.rule_id == "BT-DB-009")
            .unwrap()
            .severity,
        Severity::High
    );
    db.chmod(0o600);
    let r = audit(Dialect::Sqlite, db.path(), &AuditOptions::default()).unwrap();
    assert_eq!(count(&r, "BT-DB-009"), 0);
}

#[test]
fn sqlite_schema_objects_that_call_file_functions_are_flagged() {
    let db = TempDb::new(
        "views",
        "CREATE TABLE t (id INTEGER);\n\
         CREATE VIEW leak AS SELECT readfile('/etc/hostname') AS content;\n\
         CREATE VIEW fine AS SELECT id FROM t;",
    );
    let r = audit(Dialect::Sqlite, db.path(), &AuditOptions::default()).unwrap();
    let f: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule_id == "BT-DB-007")
        .collect();
    assert_eq!(f.len(), 1);
    assert!(f[0].file.ends_with("#view leak"), "{}", f[0].file);
    assert_eq!(f[0].severity, Severity::High);
}

#[test]
fn sqlite_audit_never_modifies_the_file_or_leaves_journals() {
    let db = TempDb::new(
        "readonly",
        "CREATE TABLE t (id INTEGER); INSERT INTO t VALUES (1), (2);",
    );
    let before = std::fs::read(&db.0).unwrap();
    let _ = audit(Dialect::Sqlite, db.path(), &AuditOptions::default()).unwrap();
    assert_eq!(
        std::fs::read(&db.0).unwrap(),
        before,
        "the database file changed"
    );
    for suffix in ["-journal", "-wal", "-shm"] {
        assert!(
            !std::path::Path::new(&format!("{}{suffix}", db.path())).exists(),
            "{suffix} was created"
        );
    }
}

#[test]
fn sqlite_rejects_files_that_are_not_databases_and_missing_files() {
    let path =
        std::env::temp_dir().join(format!("blacktoad-audit-{}-notdb.db", std::process::id()));
    std::fs::write(
        &path,
        b"this is definitely not a sqlite database, just text",
    )
    .unwrap();
    let err = audit(
        Dialect::Sqlite,
        path.to_str().unwrap(),
        &AuditOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.contains("not a SQLite database") || err.contains("not readable"),
        "{err}"
    );
    let _ = std::fs::remove_file(&path);
    let err = audit(Dialect::Sqlite, "no/such/file.db", &AuditOptions::default()).unwrap_err();
    assert!(err.contains("cannot open"), "{err}");
}

#[test]
fn sqlite_accepts_a_sqlite_scheme_prefix() {
    let db = TempDb::new("scheme", "CREATE TABLE t (id INTEGER);");
    let r = audit(
        Dialect::Sqlite,
        &format!("sqlite://{}", db.path()),
        &AuditOptions::default(),
    )
    .unwrap();
    assert_eq!(r.target, db.path());
}
