//! PostgreSQL audit. Every query is a constant below, runs inside a
//! `READ ONLY` transaction, and reads catalogs and settings, never table data.

use std::collections::HashMap;
use std::error::Error as _;
use std::time::Duration;

use blacktoad_core::audit::AuditReport;
use blacktoad_core::redact::{redact_connection_string, scrub};
use blacktoad_core::{Confidence, Dialect, Severity};
use native_tls::TlsConnector;
use postgres::config::{Host, SslMode};
use postgres::{Client, Config, Transaction};
use postgres_native_tls::MakeTlsConnector;

use crate::common::{
    host_of, is_loopback, list_limited, sensitive_columns, sensitive_columns_finding, Audit,
    Checked, Column, Spec,
};
use crate::AuditOptions;

const Q_IDENTITY: &str = "SELECT current_user::text, current_setting('server_version')";
const Q_TLS: &str = "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()";
const Q_ROLE: &str = "SELECT rolsuper, rolcreaterole, rolcreatedb, rolbypassrls, rolreplication \
                      FROM pg_roles WHERE rolname = current_user";
const Q_WRITABLE: &str = "SELECT n.nspname::text, c.relname::text FROM pg_class c \
    JOIN pg_namespace n ON n.oid = c.relnamespace \
    WHERE c.relkind IN ('r','p','v','m') AND n.nspname NOT IN ('pg_catalog','information_schema') \
    AND n.nspname NOT LIKE 'pg_toast%' AND has_table_privilege(c.oid, 'INSERT,UPDATE,DELETE,TRUNCATE') \
    ORDER BY 1, 2 LIMIT 200";
const Q_SETTINGS: &str = "SELECT name::text, setting::text FROM pg_settings \
    WHERE name IN ('ssl','password_encryption','log_connections')";
const Q_PUBLIC_TABLES: &str =
    "SELECT n.nspname::text, c.relname::text, a.privilege_type::text FROM pg_class c \
    JOIN pg_namespace n ON n.oid = c.relnamespace CROSS JOIN LATERAL aclexplode(c.relacl) a \
    WHERE a.grantee = 0 AND a.privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE') \
    AND c.relkind IN ('r','p','v','m') AND n.nspname NOT IN ('pg_catalog','information_schema') \
    ORDER BY 1, 2, 3 LIMIT 500";
const Q_PUBLIC_SCHEMAS: &str = "SELECT n.nspname::text FROM pg_namespace n \
    CROSS JOIN LATERAL aclexplode(n.nspacl) a \
    WHERE a.grantee = 0 AND a.privilege_type = 'CREATE' \
    AND n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname NOT LIKE 'pg_toast%' ORDER BY 1";
const Q_SECURITY_DEFINER: &str = "SELECT n.nspname::text, p.proname::text FROM pg_proc p \
    JOIN pg_namespace n ON n.oid = p.pronamespace \
    WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog','information_schema') \
    AND NOT EXISTS (SELECT 1 FROM unnest(coalesce(p.proconfig, '{}'::text[])) cfg WHERE cfg LIKE 'search_path=%') \
    AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e') \
    ORDER BY 1, 2 LIMIT 200";
const Q_ROUTINES: &str =
    "SELECT n.nspname::text, p.proname::text, pg_get_functiondef(p.oid)::text FROM pg_proc p \
    JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_language l ON l.oid = p.prolang \
    WHERE p.prokind IN ('f','p') AND l.lanname = 'plpgsql' \
    AND n.nspname NOT IN ('pg_catalog','information_schema') \
    AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = p.oid AND d.deptype = 'e') \
    ORDER BY 1, 2 LIMIT 1000";
const Q_COLUMNS: &str =
    "SELECT table_schema::text, table_name::text, column_name::text, data_type::text \
    FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog','information_schema') \
    ORDER BY 1, 2, ordinal_position LIMIT 50000";

/// Every query this module can run, for the read-only guarantee test.
#[cfg(test)]
pub(crate) const QUERIES: [&str; 10] = [
    Q_IDENTITY,
    Q_TLS,
    Q_ROLE,
    Q_WRITABLE,
    Q_SETTINGS,
    Q_PUBLIC_TABLES,
    Q_PUBLIC_SCHEMAS,
    Q_SECURITY_DEFINER,
    Q_ROUTINES,
    Q_COLUMNS,
];

fn db_message(e: &postgres::Error) -> String {
    match e.as_db_error() {
        Some(db) => db.message().to_string(),
        None => {
            let mut text = e.to_string();
            let mut source = e.source();
            while let Some(s) = source {
                text.push_str(&format!(": {s}"));
                source = s.source();
            }
            text
        }
    }
}

/// Run `f` in its own read-only transaction, rolled back afterwards. One
/// failing check therefore cannot poison the next.
fn in_tx<T>(
    client: &mut Client,
    f: impl FnOnce(&mut Transaction<'_>) -> Result<T, postgres::Error>,
) -> Result<T, String> {
    let mut tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .map_err(|e| db_message(&e))?;
    let out = f(&mut tx).map_err(|e| db_message(&e))?;
    let _ = tx.rollback();
    Ok(out)
}

fn connect_error(e: &postgres::Error, url: &str) -> String {
    let message = scrub(&db_message(e), url);
    let lower = message.to_ascii_lowercase();
    let hint = if lower.contains("certificate")
        || lower.contains("self signed")
        || lower.contains("self-signed")
    {
        " (the server's certificate could not be verified; fix the certificate, or use \
         --accept-invalid-certs to continue without verification)"
    } else if lower.contains("does not support tls")
        || (lower.contains("tls") && lower.contains("support"))
    {
        " (the server does not offer TLS; use --allow-plaintext to audit anyway, which is reported as a finding)"
    } else {
        ""
    };
    format!("cannot connect to the PostgreSQL server: {message}{hint}")
}

fn bool_at(row: &postgres::Row, i: usize) -> bool {
    row.try_get::<_, bool>(i).unwrap_or(false)
}

pub fn audit(url: &str, options: &AuditOptions) -> Result<AuditReport, String> {
    let target = redact_connection_string(url);
    let mut config: Config = url
        .parse()
        .map_err(|e| scrub(&format!("invalid PostgreSQL URL: {e}"), url))?;
    let mut warnings = Vec::new();

    if !url.to_ascii_lowercase().contains("sslmode=") {
        config.ssl_mode(if options.allow_plaintext {
            SslMode::Prefer
        } else {
            SslMode::Require
        });
    }
    config
        .application_name("blacktoad-audit")
        .connect_timeout(Duration::from_secs(10));
    let local = is_loopback(&host_of(url)) || {
        #[cfg(unix)]
        {
            config
                .get_hosts()
                .iter()
                .any(|h| matches!(h, Host::Unix(_)))
        }
        #[cfg(not(unix))]
        {
            false
        }
    };

    let mut builder = TlsConnector::builder();
    if options.accept_invalid_certs {
        builder
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true);
        warnings.push(
            "TLS certificate verification was disabled (--accept-invalid-certs): the server's identity was not checked"
                .to_string(),
        );
    }
    let tls = MakeTlsConnector::new(
        builder
            .build()
            .map_err(|e| format!("cannot initialise TLS: {e}"))?,
    );
    let mut client = config.connect(tls).map_err(|e| connect_error(&e, url))?;

    if let Err(e) = client.batch_execute(
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY; \
         SET statement_timeout = '15s'; SET lock_timeout = '5s'",
    ) {
        warnings.push(format!(
            "could not apply session limits: {}",
            scrub(&db_message(&e), url)
        ));
    }

    let (account, version): (String, String) = in_tx(&mut client, |tx| {
        let row = tx.query_one(Q_IDENTITY, &[])?;
        Ok((row.get(0), row.get(1)))
    })
    .map_err(|e| scrub(&format!("cannot read the session identity: {e}"), url))?;

    let mut audit = Audit::new(Dialect::Postgres, target.clone());
    check_tls(&mut audit, &mut client, local);
    check_account(&mut audit, &mut client);
    let settings = in_tx(&mut client, |tx| {
        let rows = tx.query(Q_SETTINGS, &[])?;
        Ok(rows
            .iter()
            .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
            .collect::<HashMap<_, _>>())
    });
    check_settings(&mut audit, &settings);
    check_public_grants(&mut audit, &mut client);
    check_security_definer(&mut audit, &mut client);
    check_routines(&mut audit, &mut client);
    check_columns(&mut audit, &mut client);

    Ok(AuditReport {
        database: Dialect::Postgres,
        target,
        server_version: version,
        account,
        checks: audit.checks,
        findings: audit.findings,
        warnings,
    })
}

fn check_tls(audit: &mut Audit, client: &mut Client, local: bool) {
    audit.run(
        "BT-DB-001",
        "pg_stat_ssl for this session: whether this connection is encrypted",
        |a| {
            let encrypted =
                in_tx(client, |tx| Ok(tx.query_opt(Q_TLS, &[])?.map(|r| bool_at(&r, 0))))?;
            match encrypted {
                None => Err("pg_stat_ssl returned no row for this session".into()),
                Some(true) => Ok(Checked::found(vec![])),
                Some(false) => Ok(Checked::found(vec![a.finding(Spec {
                    rule_id: "BT-DB-001",
                    severity: if local { Severity::Low } else { Severity::High },
                    confidence: Confidence::High,
                    object: None,
                    evidence: format!(
                        "this session is not encrypted ({} connection)",
                        if local { "local" } else { "remote" }
                    ),
                    explanation: "Passwords, queries and results cross the network in clear text, so anyone \
                                  who can observe the traffic can read or alter them."
                        .into(),
                    remediation: "Enable TLS on the server (ssl = on with a certificate), require it with \
                                  `hostssl` lines in pg_hba.conf, and connect with sslmode=verify-full."
                        .into(),
                    limitations: vec![
                        "Describes this audit's own connection; other clients may differ".into(),
                    ],
                })])),
            }
        },
    );
}

fn check_account(audit: &mut Audit, client: &mut Client) {
    audit.run(
        "BT-DB-002",
        "pg_roles for the current role, and pg_class privileges: whether this account can write or administer",
        |a| {
            let attrs = in_tx(client, |tx| {
                let r = tx.query_one(Q_ROLE, &[])?;
                Ok([
                    ("SUPERUSER", bool_at(&r, 0)),
                    ("CREATEROLE", bool_at(&r, 1)),
                    ("CREATEDB", bool_at(&r, 2)),
                    ("BYPASSRLS", bool_at(&r, 3)),
                    ("REPLICATION", bool_at(&r, 4)),
                ])
            })?;
            let writable = in_tx(client, |tx| {
                Ok(tx
                    .query(Q_WRITABLE, &[])?
                    .iter()
                    .map(|r| format!("{}.{}", r.get::<_, String>(0), r.get::<_, String>(1)))
                    .collect::<Vec<_>>())
            })?;
            let granted: Vec<String> =
                attrs.iter().filter(|(_, on)| *on).map(|(n, _)| n.to_string()).collect();
            if granted.is_empty() && writable.is_empty() {
                return Ok(Checked::found(vec![]));
            }
            let superuser = attrs[0].1;
            let mut parts = Vec::new();
            if !granted.is_empty() {
                parts.push(format!("role attributes: {}", granted.join(", ")));
            }
            if !writable.is_empty() {
                parts.push(format!(
                    "can write {} object(s): {}",
                    writable.len(),
                    list_limited(&writable, 5)
                ));
            }
            Ok(Checked::found(vec![a.finding(Spec {
                rule_id: "BT-DB-002",
                severity: if superuser { Severity::High } else { Severity::Medium },
                confidence: Confidence::High,
                object: None,
                evidence: parts.join("; "),
                explanation: "The account used for this audit can change data or administer the server. A \
                              scanning or reporting account that can write turns any leak of its password, \
                              or any injection through it, into data loss."
                    .into(),
                remediation: "Audit with a dedicated read-only role: LOGIN, CONNECT on the database, USAGE on \
                              schemas and SELECT only where needed, with no superuser or other attributes. \
                              Revoke write privileges granted to PUBLIC."
                    .into(),
                limitations: vec![
                    "Privileges inherited through role membership are included; column-level grants are not examined".into(),
                    "At most 200 objects are examined".into(),
                ],
            })]))
        },
    );
}

fn check_settings(audit: &mut Audit, settings: &Result<HashMap<String, String>, String>) {
    let reads = "pg_settings: ssl, password_encryption, log_connections";
    let get = |name: &str| -> Result<String, String> {
        match settings {
            Ok(map) => map
                .get(name)
                .cloned()
                .ok_or_else(|| format!("setting '{name}' is not visible to this account")),
            Err(e) => Err(e.clone()),
        }
    };
    audit.run("BT-DB-003", reads, |a| {
        let ssl = get("ssl")?;
        Ok(Checked::found(if ssl == "off" {
            vec![a.finding(Spec {
                rule_id: "BT-DB-003",
                severity: Severity::High,
                confidence: Confidence::High,
                object: None,
                evidence: "ssl = off".into(),
                explanation: "The server does not offer TLS at all, so no client can encrypt its connection."
                    .into(),
                remediation: "Set ssl = on with a server certificate and key, then require TLS with `hostssl` \
                              entries in pg_hba.conf."
                    .into(),
                limitations: vec![
                    "pg_hba.conf is not read (it needs superuser access), so whether TLS is required per client is not checked".into(),
                ],
            })]
        } else {
            vec![]
        }))
    });
    audit.run("BT-DB-004", reads, |a| {
        let enc = get("password_encryption")?;
        Ok(Checked::found(if enc != "scram-sha-256" {
            vec![a.finding(Spec {
                rule_id: "BT-DB-004",
                severity: Severity::Medium,
                confidence: Confidence::High,
                object: None,
                evidence: format!("password_encryption = {enc}"),
                explanation: "New passwords are stored with a weak hash (MD5). A stolen hash can be \
                              replayed or cracked far more easily than a SCRAM-SHA-256 verifier."
                    .into(),
                remediation: "Set password_encryption = scram-sha-256, then reset each password so it is \
                              re-stored, and use `scram-sha-256` in pg_hba.conf."
                    .into(),
                limitations: vec![
                    "Reports the setting for new passwords; existing stored hashes are not readable without superuser access".into(),
                ],
            })]
        } else {
            vec![]
        }))
    });
    audit.run("BT-DB-007", reads, |a| {
        let log = get("log_connections")?;
        Ok(Checked::found(if log == "off" {
            vec![a.finding(Spec {
                rule_id: "BT-DB-007",
                severity: Severity::Low,
                confidence: Confidence::High,
                object: None,
                evidence: "log_connections = off".into(),
                explanation:
                    "Connection attempts are not logged, so failed logins and unexpected clients \
                              leave no trace to investigate."
                        .into(),
                remediation:
                    "Set log_connections = on (and log_disconnections = on) and ship the logs to a \
                              place the database users cannot edit."
                        .into(),
                limitations: vec![],
            })]
        } else {
            vec![]
        }))
    });
}

fn check_public_grants(audit: &mut Audit, client: &mut Client) {
    audit.run(
        "BT-DB-005",
        "pg_class and pg_namespace ACLs: privileges granted to PUBLIC (every role)",
        |a| {
            let tables = in_tx(client, |tx| {
                Ok(tx
                    .query(Q_PUBLIC_TABLES, &[])?
                    .iter()
                    .map(|r| {
                        (
                            format!("{}.{}", r.get::<_, String>(0), r.get::<_, String>(1)),
                            r.get::<_, String>(2),
                        )
                    })
                    .collect::<Vec<_>>())
            })?;
            let schemas = in_tx(client, |tx| {
                Ok(tx
                    .query(Q_PUBLIC_SCHEMAS, &[])?
                    .iter()
                    .map(|r| r.get::<_, String>(0))
                    .collect::<Vec<_>>())
            })?;
            let mut findings = Vec::new();
            if !tables.is_empty() {
                let mut names: Vec<String> = Vec::new();
                for (t, p) in &tables {
                    let label = format!("{t} ({p})");
                    if !names.contains(&label) {
                        names.push(label);
                    }
                }
                findings.push(a.finding(Spec {
                    rule_id: "BT-DB-005",
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    object: None,
                    evidence: format!(
                        "PUBLIC can write {} grant(s): {}",
                        names.len(),
                        list_limited(&names, 6)
                    ),
                    explanation: "Every role, including ones created later, can modify these tables. A \
                                  low-privilege or compromised account can change data it should only read."
                        .into(),
                    remediation: "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON the table FROM PUBLIC, then grant \
                                  them only to the roles that need them."
                        .into(),
                    limitations: vec!["Only table-level ACLs are examined, not column-level grants".into()],
                }));
            }
            if !schemas.is_empty() {
                findings.push(a.finding(Spec {
                    rule_id: "BT-DB-005",
                    severity: Severity::Medium,
                    confidence: Confidence::High,
                    object: None,
                    evidence: format!("PUBLIC can CREATE objects in schema(s): {}", schemas.join(", ")),
                    explanation: "Any role can create objects here. That enables search-path attacks, where a \
                                  planted function or table is picked up by code running with more privilege."
                        .into(),
                    remediation: "REVOKE CREATE ON SCHEMA the_schema FROM PUBLIC (this is the default from \
                                  PostgreSQL 15), and grant it only to trusted roles."
                        .into(),
                    limitations: vec![],
                }));
            }
            Ok(Checked::found(findings))
        },
    );
}

fn check_security_definer(audit: &mut Audit, client: &mut Client) {
    audit.run(
        "BT-DB-006",
        "pg_proc: SECURITY DEFINER functions and whether each sets search_path",
        |a| {
            let rows = in_tx(client, |tx| {
                Ok(tx
                    .query(Q_SECURITY_DEFINER, &[])?
                    .iter()
                    .map(|r| format!("{}.{}", r.get::<_, String>(0), r.get::<_, String>(1)))
                    .collect::<Vec<_>>())
            })?;
            Ok(Checked::found(
                rows.into_iter()
                    .map(|name| {
                        a.finding(Spec {
                            rule_id: "BT-DB-006",
                            severity: Severity::High,
                            confidence: Confidence::Medium,
                            object: Some(name.clone()),
                            evidence: format!("{name} is SECURITY DEFINER with no search_path set"),
                            explanation: "The function runs with its owner's privileges but resolves names \
                                          through the caller's search_path. A caller can put their own \
                                          schema first and have the function run their objects as the owner."
                                .into(),
                            remediation: "Add `SET search_path = pg_catalog, public` (or a locked-down schema) \
                                          to the function, schema-qualify every object it uses, and revoke \
                                          EXECUTE from PUBLIC."
                                .into(),
                            limitations: vec![
                                "Whether an attacker can reach the function depends on who may execute it".into(),
                                "Extension-owned functions are not examined".into(),
                            ],
                        })
                    })
                    .collect(),
            ))
        },
    );
}

fn check_routines(audit: &mut Audit, client: &mut Client) {
    audit.run(
        "BT-SQL-003",
        "pg_get_functiondef for each PL/pgSQL function and procedure outside system schemas, scanned for dynamic SQL",
        |a| {
            let routines = in_tx(client, |tx| {
                Ok(tx
                    .query(Q_ROUTINES, &[])?
                    .iter()
                    .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1), r.get::<_, String>(2)))
                    .collect::<Vec<_>>())
            })?;
            let mut findings = Vec::new();
            for (schema, name, definition) in routines {
                let location = format!("{}#{schema}.{name}", a.target);
                findings.extend(blacktoad_rules::analyse_routine(
                    &location,
                    &definition,
                    Dialect::Postgres,
                ));
            }
            Ok(Checked::found(findings))
        },
    );
}

fn check_columns(audit: &mut Audit, client: &mut Client) {
    audit.run(
        "BT-DB-008",
        "information_schema.columns: table and column names and types (no table data)",
        |a| {
            let columns = in_tx(client, |tx| {
                Ok(tx
                    .query(Q_COLUMNS, &[])?
                    .iter()
                    .map(|r| Column {
                        schema: r.get(0),
                        table: r.get(1),
                        name: r.get(2),
                        data_type: r.get(3),
                    })
                    .collect::<Vec<_>>())
            })?;
            let found = sensitive_columns(&columns);
            Ok(Checked::found(
                sensitive_columns_finding(a, &found).into_iter().collect(),
            ))
        },
    );
}

#[cfg(test)]
mod live_tests {
    use super::*;

    /// The wrapper used for every check must refuse writes, even for a
    /// superuser. Runs only when a prepared server is available.
    #[test]
    fn transactions_are_read_only_even_for_a_superuser() {
        let Ok(addr) = std::env::var("BLACKTOAD_TEST_POSTGRES_ADDR") else {
            return;
        };
        let url = format!("postgres://bt_super:super_pw@{addr}/bt_test?sslmode=disable");
        let config: Config = url.parse().unwrap();
        let mut client = config.connect(postgres::NoTls).unwrap();
        let err = in_tx(&mut client, |tx| {
            tx.execute("INSERT INTO audit_log (message) VALUES ('x')", &[])
        })
        .unwrap_err();
        assert!(err.contains("read-only"), "{err}");
        let rows: i64 = client
            .query_one("SELECT count(*) FROM audit_log", &[])
            .unwrap()
            .get(0);
        assert_eq!(rows, 0, "a row was written");
    }
}
