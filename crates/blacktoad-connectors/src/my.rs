//! MySQL audit. Every query is a constant below. The session is set to
//! `READ ONLY` and only catalogs, variables and grants are read, never table
//! data.

use std::collections::HashMap;
use std::time::Duration;

use blacktoad_core::audit::AuditReport;
use blacktoad_core::redact::{redact_connection_string, scrub};
use blacktoad_core::{Confidence, Dialect, Severity};
use mysql::prelude::Queryable;
use mysql::{Conn, DriverError, Opts, OptsBuilder, SslOpts};

use crate::common::{
    host_of, is_loopback, list_limited, sensitive_columns, sensitive_columns_finding, Audit,
    Checked, Column, Spec,
};
use crate::AuditOptions;

const Q_IDENTITY: &str = "SELECT CURRENT_USER(), VERSION()";
const Q_TLS: &str = "SHOW SESSION STATUS LIKE 'Ssl_cipher'";
const Q_GRANTS: &str = "SHOW GRANTS";
const Q_VARIABLES: &str = "SHOW GLOBAL VARIABLES WHERE Variable_name IN \
    ('local_infile','secure_file_priv','require_secure_transport','have_ssl','default_authentication_plugin')";
const Q_ACCOUNTS: &str =
    "SELECT user, host, (authentication_string = '' OR authentication_string IS NULL), \
    account_locked, plugin FROM mysql.user";
const Q_ROUTINES: &str = "SELECT ROUTINE_SCHEMA, ROUTINE_NAME, ROUTINE_TYPE, ROUTINE_DEFINITION \
    FROM information_schema.ROUTINES \
    WHERE ROUTINE_SCHEMA NOT IN ('mysql','sys','information_schema','performance_schema')";
const Q_COLUMNS: &str = "SELECT table_schema, table_name, column_name, data_type \
    FROM information_schema.columns \
    WHERE table_schema NOT IN ('mysql','sys','information_schema','performance_schema') \
    ORDER BY 1, 2, ordinal_position LIMIT 50000";

/// Every query this module can run, for the read-only guarantee test.
#[cfg(test)]
pub(crate) const QUERIES: [&str; 7] = [
    Q_IDENTITY,
    Q_TLS,
    Q_GRANTS,
    Q_VARIABLES,
    Q_ACCOUNTS,
    Q_ROUTINES,
    Q_COLUMNS,
];

fn connect_error(e: &mysql::Error, url: &str) -> String {
    let message = scrub(&e.to_string(), url);
    let lower = message.to_ascii_lowercase();
    let hint = if matches!(e, mysql::Error::DriverError(DriverError::TlsNotSupported)) {
        " (the server does not offer TLS; use --allow-plaintext to audit anyway, which is reported as a finding)"
    } else if lower.contains("certificate")
        || lower.contains("self signed")
        || lower.contains("self-signed")
    {
        " (the server's certificate could not be verified; fix the certificate, or use \
         --accept-invalid-certs to continue without verification)"
    } else {
        ""
    };
    format!("cannot connect to the MySQL server: {message}{hint}")
}

pub fn audit(url: &str, options: &AuditOptions) -> Result<AuditReport, String> {
    let target = redact_connection_string(url);
    let base = Opts::from_url(url).map_err(|e| scrub(&format!("invalid MySQL URL: {e}"), url))?;
    let mut warnings = Vec::new();
    if options.accept_invalid_certs {
        warnings.push(
            "TLS certificate verification was disabled (--accept-invalid-certs): the server's identity was not checked"
                .to_string(),
        );
    }

    let build = |tls: bool| {
        let ssl = SslOpts::default()
            .with_danger_accept_invalid_certs(options.accept_invalid_certs)
            .with_danger_skip_domain_validation(options.accept_invalid_certs);
        OptsBuilder::from_opts(base.clone())
            .ssl_opts(if tls { Some(ssl) } else { None })
            .tcp_connect_timeout(Some(Duration::from_secs(10)))
            .read_timeout(Some(Duration::from_secs(30)))
            .write_timeout(Some(Duration::from_secs(30)))
    };
    let mut conn = match Conn::new(build(true)) {
        Ok(c) => c,
        Err(mysql::Error::DriverError(DriverError::TlsNotSupported)) if options.allow_plaintext => {
            Conn::new(build(false)).map_err(|e| connect_error(&e, url))?
        }
        Err(e) => return Err(connect_error(&e, url)),
    };

    if let Err(e) = conn.query_drop("SET SESSION TRANSACTION READ ONLY") {
        return Err(scrub(
            &format!("cannot make the session read-only, so the audit was not run: {e}"),
            url,
        ));
    }
    if let Err(e) = conn.query_drop("SET SESSION MAX_EXECUTION_TIME = 15000") {
        warnings.push(format!(
            "could not apply a query time limit: {}",
            scrub(&e.to_string(), url)
        ));
    }

    let (account, version): (String, String) = conn
        .query_first(Q_IDENTITY)
        .map_err(|e| scrub(&format!("cannot read the session identity: {e}"), url))?
        .ok_or("the server returned no session identity")?;

    let local = is_loopback(&host_of(url));
    let mut audit = Audit::new(Dialect::MySql, target.clone());
    check_tls(&mut audit, &mut conn, local);
    check_account(&mut audit, &mut conn);
    let vars: Result<HashMap<String, Option<String>>, String> = conn
        .query::<(String, Option<String>), _>(Q_VARIABLES)
        .map(|rows| rows.into_iter().collect())
        .map_err(|e| e.to_string());
    check_settings(&mut audit, &vars);
    check_accounts(&mut audit, &mut conn);
    check_routines(&mut audit, &mut conn);
    check_columns(&mut audit, &mut conn);

    Ok(AuditReport {
        database: Dialect::MySql,
        target,
        server_version: version,
        account,
        checks: audit.checks,
        findings: audit.findings,
        warnings,
    })
}

fn check_tls(audit: &mut Audit, conn: &mut Conn, local: bool) {
    audit.run(
        "BT-DB-001",
        "SHOW SESSION STATUS LIKE 'Ssl_cipher': whether this connection is encrypted",
        |a| {
            let rows: Vec<(String, String)> = conn.query(Q_TLS).map_err(|e| e.to_string())?;
            let cipher = rows.first().map(|r| r.1.clone()).unwrap_or_default();
            if !cipher.is_empty() {
                return Ok(Checked::found(vec![]));
            }
            Ok(Checked::found(vec![a.finding(Spec {
                rule_id: "BT-DB-001",
                severity: if local { Severity::Low } else { Severity::High },
                confidence: Confidence::High,
                object: None,
                evidence: format!(
                    "this session is not encrypted ({} connection)",
                    if local { "local" } else { "remote" }
                ),
                explanation: "Passwords, queries and results cross the network in clear text, so anyone who \
                              can observe the traffic can read or alter them."
                    .into(),
                remediation: "Configure TLS on the server (ssl_ca, ssl_cert, ssl_key), set \
                              require_secure_transport = ON, and connect with ssl-mode=VERIFY_IDENTITY."
                    .into(),
                limitations: vec![
                    "Describes this audit's own connection; other clients may differ".into(),
                ],
            })]))
        },
    );
}

/// What a set of `SHOW GRANTS` lines allows.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct GrantSummary {
    /// `ALL PRIVILEGES` on every database (`*.*`).
    pub all_global: bool,
    pub admin: Vec<String>,
    pub write: Vec<String>,
}

fn split_top_level(list: &str) -> Vec<String> {
    let (mut items, mut depth, mut cur) = (Vec::new(), 0, String::new());
    for ch in list.chars() {
        match ch {
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => items.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    items.push(cur);
    items
        .into_iter()
        .map(|p| {
            p.split('(')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase()
        })
        .filter(|p| !p.is_empty())
        .collect()
}

const ADMIN_PRIVILEGES: [&str; 10] = [
    "SUPER",
    "FILE",
    "SHUTDOWN",
    "RELOAD",
    "PROCESS",
    "CREATE USER",
    "GRANT OPTION",
    "SET_USER_ID",
    "REPLICATION SLAVE",
    "REPLICATION CLIENT",
];
const WRITE_PRIVILEGES: [&str; 13] = [
    "INSERT",
    "UPDATE",
    "DELETE",
    "CREATE",
    "DROP",
    "ALTER",
    "INDEX",
    "CREATE VIEW",
    "CREATE ROUTINE",
    "ALTER ROUTINE",
    "TRIGGER",
    "EVENT",
    "CREATE TEMPORARY TABLES",
];

pub(crate) fn classify_grants(lines: &[String]) -> GrantSummary {
    let mut summary = GrantSummary::default();
    let note = |list: &mut Vec<String>, p: &str| {
        if !list.iter().any(|x| x == p) {
            list.push(p.to_string());
        }
    };
    for line in lines {
        let upper = line.to_ascii_uppercase();
        let Some(rest) = upper.strip_prefix("GRANT ") else {
            continue;
        };
        let Some((privs, tail)) = rest.split_once(" ON ") else {
            continue;
        }; // role grants have no ON
        let scope = tail.split(" TO ").next().unwrap_or("").trim();
        for p in split_top_level(privs) {
            if p == "ALL PRIVILEGES" || p == "ALL" {
                if scope == "*.*" {
                    summary.all_global = true;
                }
                note(&mut summary.write, "ALL PRIVILEGES");
            } else if ADMIN_PRIVILEGES.contains(&p.as_str()) || p.ends_with("_ADMIN") {
                note(&mut summary.admin, &p);
            } else if WRITE_PRIVILEGES.contains(&p.as_str()) {
                note(&mut summary.write, &p);
            }
        }
        if upper.contains("WITH GRANT OPTION") {
            note(&mut summary.admin, "GRANT OPTION");
        }
    }
    summary
}

fn check_account(audit: &mut Audit, conn: &mut Conn) {
    audit.run(
        "BT-DB-002",
        "SHOW GRANTS for the current account: whether it can write or administer",
        |a| {
            let lines: Vec<String> = conn.query(Q_GRANTS).map_err(|e| e.to_string())?;
            let g = classify_grants(&lines);
            if g.admin.is_empty() && g.write.is_empty() {
                return Ok(Checked::found(vec![]));
            }
            let mut parts = Vec::new();
            if !g.admin.is_empty() {
                parts.push(format!("administrative: {}", list_limited(&g.admin, 8)));
            }
            if !g.write.is_empty() {
                parts.push(format!("can modify data or schema: {}", list_limited(&g.write, 8)));
            }
            Ok(Checked::found(vec![a.finding(Spec {
                rule_id: "BT-DB-002",
                severity: if g.all_global || !g.admin.is_empty() {
                    Severity::High
                } else {
                    Severity::Medium
                },
                confidence: Confidence::High,
                object: None,
                evidence: parts.join("; "),
                explanation: "The account used for this audit can change data or administer the server. A \
                              scanning or reporting account that can write turns any leak of its password, \
                              or any injection through it, into data loss."
                    .into(),
                remediation: "Audit with a dedicated read-only account: GRANT SELECT on the needed schemas and \
                              SHOW_ROUTINE (MySQL 8.0.20+) to read routine definitions, nothing else."
                    .into(),
                limitations: vec![
                    "Privileges granted through roles are included only if they appear in SHOW GRANTS".into(),
                ],
            })]))
        },
    );
}

fn check_settings(audit: &mut Audit, vars: &Result<HashMap<String, Option<String>>, String>) {
    let reads = "SHOW GLOBAL VARIABLES: have_ssl, require_secure_transport, local_infile, secure_file_priv, default_authentication_plugin";
    let var = |name: &str| -> Result<Option<Option<String>>, String> {
        match vars {
            Ok(m) => Ok(m.get(name).cloned()),
            Err(e) => Err(e.clone()),
        }
    };
    audit.run("BT-DB-003", reads, |a| {
        let have_ssl = var("have_ssl")?.flatten().unwrap_or_default().to_ascii_uppercase();
        let required =
            var("require_secure_transport")?.flatten().unwrap_or_default().to_ascii_uppercase();
        let (severity, evidence, why) = if have_ssl == "DISABLED" {
            (
                Severity::High,
                "have_ssl = DISABLED".to_string(),
                "The server has TLS turned off, so no client can encrypt its connection.",
            )
        } else if required == "OFF" || required == "0" {
            (
                Severity::Medium,
                "require_secure_transport = OFF".to_string(),
                "The server offers TLS but does not require it, so any client can still connect in clear text.",
            )
        } else {
            return Ok(Checked::found(vec![]));
        };
        Ok(Checked::found(vec![a.finding(Spec {
            rule_id: "BT-DB-003",
            severity,
            confidence: Confidence::High,
            object: None,
            evidence,
            explanation: why.into(),
            remediation: "Configure TLS (ssl_ca, ssl_cert, ssl_key) and set require_secure_transport = ON."
                .into(),
            limitations: vec!["Per-account REQUIRE SSL settings are not examined".into()],
        })]))
    });
    match var("default_authentication_plugin") {
        Ok(Some(plugin)) => audit.run("BT-DB-004", reads, |a| {
            let plugin = plugin.unwrap_or_default();
            Ok(Checked::found(if plugin == "mysql_native_password" {
                vec![a.finding(Spec {
                    rule_id: "BT-DB-004",
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    object: None,
                    evidence: format!("default_authentication_plugin = {plugin}"),
                    explanation: "New accounts use a SHA-1 based password scheme that is much easier to crack \
                                  or replay than caching_sha2_password."
                        .into(),
                    remediation: "Set default_authentication_plugin = caching_sha2_password (or the \
                                  authentication_policy equivalent) and re-create or alter accounts so their \
                                  passwords use it."
                        .into(),
                    limitations: vec![
                        "Describes the default for new accounts; existing accounts may use other plugins".into(),
                    ],
                })]
            } else {
                vec![]
            }))
        }),
        Ok(None) => audit.not_applicable(
            "BT-DB-004",
            reads,
            "default_authentication_plugin does not exist on this server version",
        ),
        Err(e) => audit.run("BT-DB-004", reads, |_| Err(e)),
    }
    audit.run("BT-DB-007", reads, |a| {
        let mut findings = Vec::new();
        let infile = var("local_infile")?.flatten().unwrap_or_default().to_ascii_uppercase();
        if infile == "ON" || infile == "1" {
            findings.push(a.finding(Spec {
                rule_id: "BT-DB-007",
                severity: Severity::Medium,
                confidence: Confidence::High,
                object: None,
                evidence: "local_infile = ON".into(),
                explanation: "LOAD DATA LOCAL lets a server or a man-in-the-middle ask a client for any \
                              file the client can read."
                    .into(),
                remediation: "Set local_infile = OFF unless a job needs it, and enable it per connection."
                    .into(),
                limitations: vec![],
            }));
        }
        if let Some(Some(path)) = var("secure_file_priv")? {
            if path.is_empty() {
                findings.push(a.finding(Spec {
                    rule_id: "BT-DB-007",
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    object: None,
                    evidence: "secure_file_priv is empty".into(),
                    explanation: "Accounts with the FILE privilege can read and write files anywhere the \
                                  server process can."
                        .into(),
                    remediation: "Set secure_file_priv to a dedicated directory, or to NULL to disable import and export."
                        .into(),
                    limitations: vec![],
                }));
            }
        }
        Ok(Checked::found(findings))
    });
}

type AccountRow = (String, String, i64, String, String);

fn check_accounts(audit: &mut Audit, conn: &mut Conn) {
    audit.run(
        "BT-DB-005",
        "mysql.user: anonymous accounts and accounts with no password (usernames and hosts only, no hashes)",
        |a| {
            let rows: Vec<AccountRow> = conn
                .query(Q_ACCOUNTS)
                .map_err(|e| format!("mysql.user cannot be read by this account: {e}"))?;
            let open: Vec<&AccountRow> = rows.iter().filter(|r| r.3 != "Y").collect();
            let anonymous: Vec<String> =
                open.iter().filter(|r| r.0.is_empty()).map(|r| format!("''@'{}'", r.1)).collect();
            let no_password: Vec<String> = open
                .iter()
                .filter(|r| r.2 == 1 && !r.0.is_empty() && !r.4.contains("socket"))
                .map(|r| format!("'{}'@'{}'", r.0, r.1))
                .collect();
            let mut findings = Vec::new();
            if !anonymous.is_empty() {
                findings.push(a.finding(Spec {
                    rule_id: "BT-DB-005",
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    object: None,
                    evidence: format!("anonymous account(s): {}", list_limited(&anonymous, 6)),
                    explanation: "An anonymous account matches any username, which weakens every access \
                                  control that depends on knowing who is connecting."
                        .into(),
                    remediation: "DROP USER the anonymous accounts.".into(),
                    limitations: vec!["Locked accounts are ignored".into()],
                }));
            }
            if !no_password.is_empty() {
                findings.push(a.finding(Spec {
                    rule_id: "BT-DB-005",
                    severity: Severity::High,
                    confidence: Confidence::High,
                    object: None,
                    evidence: format!("account(s) with no password: {}", list_limited(&no_password, 6)),
                    explanation: "Anyone who can reach the server can log in as these accounts without a password."
                        .into(),
                    remediation: "ALTER USER ... IDENTIFIED BY a strong password, or lock or drop the account."
                        .into(),
                    limitations: vec![
                        "Accounts using socket authentication and locked accounts are ignored".into(),
                        "Password hashes are not read".into(),
                    ],
                }));
            }
            Ok(Checked::found(findings))
        },
    );
}

fn check_routines(audit: &mut Audit, conn: &mut Conn) {
    audit.run(
        "BT-SQL-003",
        "information_schema.ROUTINES: stored procedure and function bodies, scanned for dynamic SQL",
        |a| {
            let rows: Vec<(String, String, String, Option<String>)> =
                conn.query(Q_ROUTINES).map_err(|e| e.to_string())?;
            let (mut findings, mut unreadable) = (Vec::new(), 0usize);
            for (schema, name, _kind, definition) in rows {
                match definition {
                    Some(body) => {
                        let location = format!("{}#{schema}.{name}", a.target);
                        findings.extend(blacktoad_rules::analyse_routine(
                            &location,
                            &body,
                            Dialect::MySql,
                        ));
                    }
                    None => unreadable += 1,
                }
            }
            let partial = (unreadable > 0).then(|| {
                format!(
                    "{unreadable} routine definition(s) could not be read; grant the audit account SHOW_ROUTINE"
                )
            });
            Ok(Checked { findings, partial })
        },
    );
}

fn check_columns(audit: &mut Audit, conn: &mut Conn) {
    audit.run(
        "BT-DB-008",
        "information_schema.columns: table and column names and types (no table data)",
        |a| {
            let rows: Vec<(String, String, String, String)> =
                conn.query(Q_COLUMNS).map_err(|e| e.to_string())?;
            let columns: Vec<Column> = rows
                .into_iter()
                .map(|(schema, table, name, data_type)| Column {
                    schema,
                    table,
                    name,
                    data_type,
                })
                .collect();
            let found = sensitive_columns(&columns);
            Ok(Checked::found(
                sensitive_columns_finding(a, &found).into_iter().collect(),
            ))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grants(lines: &[&str]) -> GrantSummary {
        classify_grants(&lines.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn read_only_account_has_no_write_or_admin_privileges() {
        let g = grants(&[
            "GRANT USAGE ON *.* TO `bt_readonly`@`%`",
            "GRANT SHOW_ROUTINE ON *.* TO `bt_readonly`@`%`",
            "GRANT SELECT ON `bt_test`.* TO `bt_readonly`@`%`",
            "GRANT SELECT (id, email) ON `bt_test`.`users` TO `bt_readonly`@`%`",
        ]);
        assert_eq!(g, GrantSummary::default());
    }

    #[test]
    fn full_admin_account_is_recognised() {
        let g = grants(&[
            "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, SUPER, FILE ON *.* TO `a`@`%` WITH GRANT OPTION",
            "GRANT APPLICATION_PASSWORD_ADMIN,AUDIT_ADMIN,SET_USER_ID,SYSTEM_USER ON *.* TO `a`@`%` WITH GRANT OPTION",
        ]);
        assert!(
            g.admin.contains(&"SUPER".to_string()) && g.admin.contains(&"AUDIT_ADMIN".to_string())
        );
        assert!(g.admin.contains(&"GRANT OPTION".to_string()));
        assert!(g.write.contains(&"INSERT".to_string()) && g.write.contains(&"DROP".to_string()));
        assert!(!g.all_global);
    }

    #[test]
    fn all_privileges_is_global_only_on_star_dot_star() {
        assert!(grants(&["GRANT ALL PRIVILEGES ON *.* TO `a`@`%`"]).all_global);
        let scoped = grants(&["GRANT ALL PRIVILEGES ON `app`.* TO `a`@`%`"]);
        assert!(!scoped.all_global && scoped.write == vec!["ALL PRIVILEGES"]);
    }

    #[test]
    fn role_grants_and_column_privileges_do_not_count() {
        assert_eq!(
            grants(&["GRANT `reporting`@`%` TO `a`@`%`"]),
            GrantSummary::default()
        );
        assert_eq!(
            grants(&["GRANT UPDATE (note) ON `d`.`t` TO `a`@`%`"]).write,
            vec!["UPDATE"]
        );
    }
}
