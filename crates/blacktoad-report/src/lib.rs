//! Rendering. All terminal output is written through `anstream`, which strips
//! colour codes automatically for pipes, `NO_COLOR` and unsupported consoles.

use std::io::{self, Write};

use anstyle::{AnsiColor, Style};
use blacktoad_core::audit::{AuditReport, CheckStatus};
use blacktoad_core::config::Config;
use blacktoad_core::discovery::{Discovery, SourceKind};
use blacktoad_core::rules::{RuleInfo, RuleStatus};
use blacktoad_core::scan::{severity_counts, DialectSource, FileOutcome, FileScan, ScanStatus};
use blacktoad_core::{Dialect, Finding, Severity, DEVELOPMENT_STAGE, VERSION};
use serde_json::{json, Value};

pub const BANNER: &str = r"  ____  _            _    _____              _
 | __ )| | __ _  ___| | _|_   _|__   __ _  __| |
 |  _ \| |/ _` |/ __| |/ / | |/ _ \ / _` |/ _` |
 | |_) | | (_| | (__|   <  | | (_) | (_| | (_| |
 |____/|_|\__,_|\___|_|\_\ |_|\___/ \__,_|\__,_|";

pub const TAGLINE: &str = "Inspect. Analyse. Secure.";

const MAX_LISTED_DIAGNOSTICS: usize = 20;
const MAX_LISTED_FINDINGS: usize = 100;

fn severity_style(s: Severity) -> Style {
    let color = match s {
        Severity::Critical => AnsiColor::Red,
        Severity::High => AnsiColor::Red,
        Severity::Medium => AnsiColor::Yellow,
        Severity::Low => AnsiColor::Blue,
        Severity::Info => AnsiColor::Cyan,
    };
    let style = Style::new().fg_color(Some(color.into()));
    if s == Severity::Critical {
        style.bold()
    } else {
        style
    }
}

pub fn write_banner(w: &mut dyn Write) -> io::Result<()> {
    let s = Style::new().bold().fg_color(Some(AnsiColor::Green.into()));
    writeln!(w, "{s}{BANNER}{s:#}")?;
    writeln!(w, "  {TAGLINE}\n")
}

pub fn write_version(w: &mut dyn Write) -> io::Result<()> {
    write_banner(w)?;
    writeln!(w, "blacktoad {VERSION}")?;
    writeln!(
        w,
        "platform: {}-{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )?;
    writeln!(w, "status:   {DEVELOPMENT_STAGE}")
}

pub fn write_rules_table(w: &mut dyn Write, rules: &[RuleInfo]) -> io::Result<()> {
    let bold = Style::new().bold();
    writeln!(
        w,
        "{bold}{:<11}{:<10}{:<15}TITLE{bold:#}",
        "ID", "SEVERITY", "STATUS"
    )?;
    for r in rules {
        let sev = severity_style(r.default_severity);
        let status = match r.status {
            RuleStatus::Planned => format!("planned ({})", r.milestone),
            RuleStatus::Implemented => "implemented".to_string(),
        };
        writeln!(
            w,
            "{:<11}{sev}{:<10}{sev:#}{:<15}{}",
            r.id,
            r.default_severity.as_str(),
            status,
            r.title
        )?;
    }
    let implemented = rules
        .iter()
        .filter(|r| r.status == RuleStatus::Implemented)
        .count();
    writeln!(
        w,
        "\n{} rules catalogued, {} implemented",
        rules.len(),
        implemented
    )
}

pub fn rules_json(rules: &[RuleInfo]) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&json!({
        "tool": "blacktoad",
        "version": VERSION,
        "rules": rules,
    }))
}

fn dialect_label(d: Option<Dialect>) -> String {
    match d {
        Some(d) => d.to_string(),
        None => "not specified".to_string(),
    }
}

pub fn write_discovery(
    w: &mut dyn Write,
    d: &Discovery,
    dialect: Option<Dialect>,
) -> io::Result<()> {
    writeln!(w, "Scan target")?;
    writeln!(w, "  SQL files:    {}", d.count(SourceKind::Sql))?;
    writeln!(w, "  Python files: {}", d.count(SourceKind::Python))?;
    writeln!(w, "  Dialect:      {}", dialect_label(dialect))?;
    writeln!(w)
}

/// The configuration in use. Printed on every scan because declaring a
/// function safe silences findings, and that should never be invisible.
pub fn write_config(w: &mut dyn Write, source: Option<&str>, config: &Config) -> io::Result<()> {
    let Some(path) = source else { return Ok(()) };
    let bold = Style::new().bold();
    writeln!(w, "{bold}Configuration{bold:#}")?;
    writeln!(w, "  file:           {path}")?;
    if config.python.safe_functions.is_empty() {
        writeln!(w, "  safe functions: none")?;
    } else {
        writeln!(
            w,
            "  safe functions: {} (their results are trusted and not reported)",
            config.python.safe_functions.join(", ")
        )?;
    }
    writeln!(w)
}

fn candidates_label(c: &[Dialect]) -> String {
    c.iter()
        .map(|d| d.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Per-file parse results. Incomplete parses are shown prominently: a file
/// with diagnostics has parts BlackToad could not read.
pub fn write_scan_results(w: &mut dyn Write, scans: &[FileScan]) -> io::Result<()> {
    let bold = Style::new().bold();
    let warn = Style::new().fg_color(Some(AnsiColor::Yellow.into()));
    let ok = Style::new().fg_color(Some(AnsiColor::Green.into()));
    writeln!(w, "{bold}Parse results{bold:#}")?;

    let (mut complete, mut incomplete, mut other) = (0usize, 0usize, 0usize);
    for scan in scans {
        let kind = scan.kind.as_str();
        match &scan.outcome {
            FileOutcome::Parsed(sum) => {
                let how = match sum.dialect_source {
                    DialectSource::Explicit => format!("{}, explicit", sum.dialect),
                    DialectSource::Detected if sum.candidates.is_empty() => {
                        format!("{}, best guess; no dialect parsed it cleanly", sum.dialect)
                    }
                    DialectSource::Detected => format!(
                        "{}, detected; valid in: {}",
                        sum.dialect,
                        candidates_label(&sum.candidates)
                    ),
                };
                let state = if sum.is_complete() {
                    complete += 1;
                    format!("{ok}complete{ok:#}")
                } else {
                    incomplete += 1;
                    format!(
                        "{warn}INCOMPLETE ({}){warn:#}",
                        plural(sum.diagnostics.len(), "diagnostic", "diagnostics")
                    )
                };
                writeln!(
                    w,
                    "  [{kind}] {}\n        {how}; {}; {state}",
                    scan.path,
                    plural(sum.statements, "statement", "statements")
                )?;
                for diag in sum.diagnostics.iter().take(MAX_LISTED_DIAGNOSTICS) {
                    writeln!(
                        w,
                        "        {}:{}:{}: {}",
                        scan.path, diag.line, diag.column, diag.message
                    )?;
                }
                if sum.diagnostics.len() > MAX_LISTED_DIAGNOSTICS {
                    writeln!(
                        w,
                        "        ... and {} more (use --format json for all)",
                        sum.diagnostics.len() - MAX_LISTED_DIAGNOSTICS
                    )?;
                }
            }
            FileOutcome::PythonAnalysed {
                execution_sites,
                unparsed_sql,
            } => {
                let state = if *unparsed_sql == 0 {
                    complete += 1;
                    format!("{ok}complete{ok:#}")
                } else {
                    incomplete += 1;
                    format!(
                        "{warn}INCOMPLETE ({} could not be parsed){warn:#}",
                        plural(*unparsed_sql, "SQL string", "SQL strings")
                    )
                };
                writeln!(
                    w,
                    "  [{kind}] {}\n        analysed; {}; {state}",
                    scan.path,
                    plural(
                        *execution_sites,
                        "SQL execution call",
                        "SQL execution calls"
                    )
                )?;
            }
            FileOutcome::Skipped { reason } => {
                other += 1;
                writeln!(
                    w,
                    "  [{kind}] {}\n        {warn}skipped{warn:#}: {reason}",
                    scan.path
                )?;
            }
            FileOutcome::NotAnalysed { reason } => {
                other += 1;
                writeln!(
                    w,
                    "  [{kind}] {}\n        not analysed: {reason}",
                    scan.path
                )?;
            }
        }
    }
    writeln!(
        w,
        "\n{complete} fully parsed, {incomplete} incomplete, {other} skipped or not analysed\n"
    )
}

fn confidence_label(f: &Finding) -> &'static str {
    match f.confidence {
        blacktoad_core::Confidence::Low => "low",
        blacktoad_core::Confidence::Medium => "medium",
        blacktoad_core::Confidence::High => "high",
    }
}

/// Findings, most severe first. Every finding shows its evidence and its
/// limitations so the reader can judge it instead of trusting it blindly.
pub fn write_findings(w: &mut dyn Write, scans: &[FileScan]) -> io::Result<()> {
    let all: Vec<&Finding> = scans.iter().flat_map(|s| &s.findings).collect();
    write_finding_list(w, &all, &severity_counts(scans))
}

/// Findings, most severe first. Every finding shows its evidence and its
/// limitations so the reader can judge it instead of trusting it blindly.
fn write_finding_list(
    w: &mut dyn Write,
    findings: &[&Finding],
    counts: &[(Severity, usize)],
) -> io::Result<()> {
    let bold = Style::new().bold();
    let mut all: Vec<&Finding> = findings.to_vec();
    all.sort_by(|a, b| {
        (std::cmp::Reverse(a.severity), &a.file, a.line, &a.rule_id).cmp(&(
            std::cmp::Reverse(b.severity),
            &b.file,
            b.line,
            &b.rule_id,
        ))
    });

    writeln!(w, "{bold}Findings{bold:#}")?;
    if all.is_empty() {
        let implemented = blacktoad_core::rules::implemented_count();
        writeln!(
            w,
            "  none from the rules that ran ({implemented} of {} rules are implemented)\n",
            blacktoad_core::rules::RULES.len()
        )?;
        return Ok(());
    }

    for f in all.iter().take(MAX_LISTED_FINDINGS) {
        let sev = severity_style(f.severity);
        let dialect = f
            .dialect
            .map(|d| d.to_string())
            .unwrap_or_else(|| "unknown".into());
        writeln!(
            w,
            "\n  {sev}{:<8}{sev:#} {}  {}  (confidence: {})",
            f.severity.as_str().to_uppercase(),
            f.rule_id,
            f.title,
            confidence_label(f)
        )?;
        // Database findings have no line number (line 0).
        if f.line == 0 {
            writeln!(w, "    at:       {}  [{dialect}]", f.file)?;
        } else {
            writeln!(w, "    at:       {}:{}  [{dialect}]", f.file, f.line)?;
        }
        writeln!(w, "    evidence: {}", f.evidence)?;
        writeln!(w, "    why:      {}", f.explanation)?;
        writeln!(w, "    fix:      {}", f.remediation)?;
        for l in &f.limitations {
            writeln!(w, "    limit:    {l}")?;
        }
    }
    if all.len() > MAX_LISTED_FINDINGS {
        writeln!(
            w,
            "\n  ... and {} more (use --format json for all)",
            all.len() - MAX_LISTED_FINDINGS
        )?;
    }
    let counts: Vec<String> = counts
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(sev, n)| format!("{n} {sev}"))
        .collect();
    writeln!(
        w,
        "\n  {} ({})\n",
        plural(all.len(), "finding", "findings"),
        counts.join(", ")
    )
}

/// The audit view: who ran it, every check with what it read and how it
/// ended, then the findings. A skipped check is shown as skipped, so it can
/// never be mistaken for a pass.
pub fn write_audit(w: &mut dyn Write, report: &AuditReport) -> io::Result<()> {
    let bold = Style::new().bold();
    let ok = Style::new().fg_color(Some(AnsiColor::Green.into()));
    let warn = Style::new().fg_color(Some(AnsiColor::Yellow.into()));
    let dim = Style::new().fg_color(Some(AnsiColor::BrightBlack.into()));
    writeln!(w, "{bold}Audit target{bold:#}")?;
    writeln!(w, "  database: {}", report.database)?;
    writeln!(w, "  target:   {}", report.target)?;
    writeln!(w, "  server:   {}", report.server_version)?;
    writeln!(w, "  account:  {}", report.account)?;
    writeln!(
        w,
        "  mode:     read-only (catalogs and settings only; no table data is read)"
    )?;
    for message in &report.warnings {
        writeln!(w, "  {warn}warning:{warn:#} {message}")?;
    }
    writeln!(w, "\n{bold}Checks{bold:#}")?;
    for c in &report.checks {
        let (label, style) = match &c.status {
            CheckStatus::Passed => ("passed".to_string(), ok),
            CheckStatus::Findings { count } => (
                format!("{} reported", plural(*count, "finding", "findings")),
                warn,
            ),
            CheckStatus::Partial { .. } => ("PARTIAL".to_string(), warn),
            CheckStatus::Skipped { .. } => ("SKIPPED".to_string(), warn),
            CheckStatus::NotApplicable { .. } => ("not applicable".to_string(), dim),
        };
        writeln!(w, "  {style}[{label}]{style:#} {}  {}", c.rule_id, c.title)?;
        writeln!(w, "        reads: {}", c.reads)?;
        match &c.status {
            CheckStatus::Partial { reason }
            | CheckStatus::Skipped { reason }
            | CheckStatus::NotApplicable { reason } => writeln!(w, "        note:  {reason}")?,
            _ => {}
        }
    }
    writeln!(w)?;
    let all: Vec<&Finding> = report.findings.iter().collect();
    let counts: Vec<(Severity, usize)> = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ]
    .into_iter()
    .map(|sev| (sev, all.iter().filter(|f| f.severity == sev).count()))
    .collect();
    write_finding_list(w, &all, &counts)
}

/// JSON report of an audit, with the same status and exit code semantics as a scan.
pub fn audit_json(
    report: &AuditReport,
    status: ScanStatus,
    fail_on: Severity,
) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&json!({
        "tool": "blacktoad",
        "version": VERSION,
        "command": "audit",
        "status": status.as_str(),
        "exit_code": status.exit_status().code(),
        "fail_on": fail_on,
        "database": report.database,
        "target": report.target,
        "server_version": report.server_version,
        "account": report.account,
        "warnings": report.warnings,
        "checks": report.checks,
        "findings": report.findings,
        "summary": {
            "checks": report.checks.len(),
            "checks_incomplete": report.checks.iter().filter(|c| c.is_incomplete()).count(),
            "findings": report.findings.len(),
        },
    }))
}

/// The last line of a scan. "clean" is printed only when everything was
/// analysed and nothing at or above the threshold was found.
pub fn write_status(w: &mut dyn Write, status: ScanStatus, fail_on: Severity) -> io::Result<()> {
    let bold = Style::new().bold();
    let red = Style::new().bold().fg_color(Some(AnsiColor::Red.into()));
    let yellow = Style::new().bold().fg_color(Some(AnsiColor::Yellow.into()));
    let green = Style::new().bold().fg_color(Some(AnsiColor::Green.into()));
    let code = status.exit_status().code();
    match status {
        ScanStatus::Findings => writeln!(
            w,
            "{bold}Result:{bold:#} {red}FINDINGS{red:#} at or above '{fail_on}' (exit code {code})"
        ),
        ScanStatus::Incomplete => writeln!(
            w,
            "{bold}Result:{bold:#} {yellow}INCOMPLETE{yellow:#} (exit code {code}). Some input was not fully \
             analysed, so this is not a clean result."
        ),
        ScanStatus::Clean => writeln!(
            w,
            "{bold}Result:{bold:#} {green}CLEAN{green:#} (exit code {code}). No findings at or above \
             '{fail_on}' from the rules that ran."
        ),
    }
}

/// JSON report. `status` is one of `findings`, `incomplete` or `clean`; an
/// empty `findings` list alone must never be read as "nothing is wrong".
pub fn scan_json(
    scans: &[FileScan],
    dialect: Option<Dialect>,
    status: ScanStatus,
    fail_on: Severity,
    config: Option<(&str, &Config)>,
) -> Result<String, serde_json::Error> {
    let findings: Vec<&Finding> = scans.iter().flat_map(|s| &s.findings).collect();
    let by_severity: serde_json::Map<String, Value> = severity_counts(scans)
        .into_iter()
        .map(|(sev, n)| (sev.as_str().to_string(), json!(n)))
        .collect();
    serde_json::to_string_pretty(&json!({
        "tool": "blacktoad",
        "version": VERSION,
        "status": status.as_str(),
        "exit_code": status.exit_status().code(),
        "fail_on": fail_on,
        "dialect": dialect,
        "config": config.map(|(path, c)| json!({
            "path": path,
            "python": { "safe_functions": c.python.safe_functions },
        })),
        "rules_implemented": blacktoad_core::rules::implemented_count(),
        "rules_total": blacktoad_core::rules::RULES.len(),
        "summary": {
            "files": scans.len(),
            "files_fully_analysed": scans.iter().filter(|s| s.is_fully_analysed()).count(),
            "findings": findings.len(),
            "findings_by_severity": by_severity,
        },
        "files": scans,
        "findings": findings,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use anstream::AutoStream;
    use blacktoad_core::discovery::SourceFile;
    use blacktoad_core::rules::RULES;
    use std::path::PathBuf;

    fn plain() -> AutoStream<Vec<u8>> {
        AutoStream::never(Vec::new())
    }

    fn text(w: AutoStream<Vec<u8>>) -> String {
        String::from_utf8(w.into_inner()).unwrap()
    }

    #[test]
    fn rules_table_lists_every_rule_without_escape_codes() {
        let mut w = plain();
        write_rules_table(&mut w, RULES).unwrap();
        let out = text(w);
        assert!(!out.contains('\x1b'));
        for r in RULES {
            assert!(out.contains(r.id));
        }
        assert!(out.contains("19 rules catalogued"));
    }

    #[test]
    fn rules_json_is_valid_and_complete() {
        let v: Value = serde_json::from_str(&rules_json(RULES).unwrap()).unwrap();
        assert_eq!(v["rules"].as_array().unwrap().len(), 19);
        assert_eq!(v["rules"][0]["id"], "BT-SQL-001");
        assert_eq!(v["rules"][0]["default_severity"], "high");
    }

    fn parsed(path: &str, diags: usize, statements: usize) -> FileScan {
        use blacktoad_core::scan::{Diagnostic, DiagnosticKind, ParseSummary};
        FileScan {
            path: path.into(),
            kind: SourceKind::Sql,
            findings: Vec::new(),
            outcome: FileOutcome::Parsed(ParseSummary {
                dialect: Dialect::Postgres,
                dialect_source: DialectSource::Detected,
                candidates: vec![Dialect::Postgres, Dialect::Sqlite],
                statements,
                diagnostics: (0..diags)
                    .map(|i| Diagnostic {
                        kind: DiagnosticKind::Syntax,
                        line: i as u32 + 1,
                        column: 1,
                        message: "bad".into(),
                    })
                    .collect(),
            }),
        }
    }

    #[test]
    fn scan_results_show_complete_and_incomplete_files() {
        let scans = vec![parsed("ok.sql", 0, 1), parsed("bad.sql", 2, 3)];
        let mut w = plain();
        write_scan_results(&mut w, &scans).unwrap();
        let out = text(w);
        assert!(out.contains("1 statement;"), "{out}");
        assert!(out.contains("complete"));
        assert!(out.contains("INCOMPLETE (2 diagnostics)"));
        assert!(out.contains("bad.sql:2:1: bad"));
        assert!(out.contains("valid in: postgres, sqlite"));
        assert!(out.contains("1 fully parsed, 1 incomplete, 0 skipped"));
    }

    #[test]
    fn scan_results_cap_long_diagnostic_lists() {
        let mut w = plain();
        write_scan_results(&mut w, &[parsed("big.sql", 25, 0)]).unwrap();
        assert!(text(w).contains("and 5 more"));
    }

    #[test]
    fn python_files_show_execution_sites_and_unparsed_sql() {
        let py = |unparsed| FileScan {
            path: "app.py".into(),
            kind: SourceKind::Python,
            outcome: FileOutcome::PythonAnalysed {
                execution_sites: 3,
                unparsed_sql: unparsed,
            },
            findings: Vec::new(),
        };
        let mut w = plain();
        write_scan_results(&mut w, &[py(0), py(2)]).unwrap();
        let out = text(w);
        assert!(
            out.contains("analysed; 3 SQL execution calls; complete"),
            "{out}"
        );
        assert!(
            out.contains("INCOMPLETE (2 SQL strings could not be parsed)"),
            "{out}"
        );
        assert!(out.contains("1 fully parsed, 1 incomplete"));
    }

    #[test]
    fn skipped_and_unanalysed_files_are_listed_with_reasons() {
        let scans = vec![
            FileScan {
                path: "a.sql".into(),
                kind: SourceKind::Sql,
                outcome: FileOutcome::Skipped {
                    reason: "too big".into(),
                },
                findings: Vec::new(),
            },
            FileScan {
                path: "b.py".into(),
                kind: SourceKind::Python,
                outcome: FileOutcome::NotAnalysed {
                    reason: "later".into(),
                },
                findings: Vec::new(),
            },
        ];
        let mut w = plain();
        write_scan_results(&mut w, &scans).unwrap();
        let out = text(w);
        assert!(out.contains("skipped: too big"));
        assert!(out.contains("not analysed: later"));
    }

    #[test]
    fn discovery_summary_counts_files() {
        let d = Discovery {
            files: (0..3)
                .map(|i| SourceFile {
                    path: PathBuf::from(format!("f{i}.sql")),
                    kind: SourceKind::Sql,
                })
                .collect(),
        };
        let mut w = plain();
        write_discovery(&mut w, &d, Some(Dialect::Postgres)).unwrap();
        let out = text(w);
        assert!(out.contains("SQL files:    3"));
        assert!(out.contains("postgres"));
    }

    fn sample_finding(sev: Severity) -> Finding {
        Finding {
            rule_id: "BT-SQL-004".into(),
            title: "Tautological SQL predicate".into(),
            severity: sev,
            confidence: blacktoad_core::Confidence::High,
            file: "a.sql".into(),
            line: 2,
            dialect: Some(Dialect::Postgres),
            evidence: "SELECT 1 OR 1 = 1".into(),
            explanation: "because".into(),
            remediation: "do this".into(),
            limitations: vec!["only literals".into()],
        }
    }

    #[test]
    fn findings_are_listed_with_evidence_fix_and_limits() {
        let mut scan = parsed("a.sql", 0, 1);
        scan.findings = vec![
            sample_finding(Severity::Medium),
            sample_finding(Severity::High),
        ];
        let mut w = plain();
        write_findings(&mut w, &[scan]).unwrap();
        let out = text(w);
        assert!(
            out.find("HIGH").unwrap() < out.find("MEDIUM").unwrap(),
            "{out}"
        );
        assert!(out.contains("a.sql:2  [postgres]"));
        assert!(out.contains("evidence: SELECT 1 OR 1 = 1"));
        assert!(out.contains("fix:      do this"));
        assert!(out.contains("limit:    only literals"));
        assert!(out.contains("2 findings (1 high, 1 medium)"));
    }

    fn sample_audit() -> AuditReport {
        use blacktoad_core::audit::CheckResult;
        let check = |rule: &str, status| CheckResult {
            rule_id: rule.into(),
            title: format!("title {rule}"),
            reads: format!("reads for {rule}"),
            status,
        };
        let mut finding = sample_finding(Severity::High);
        finding.file = "postgres://u:****@h/db#public.f".into();
        finding.line = 0;
        AuditReport {
            database: Dialect::Postgres,
            target: "postgres://u:****@h/db".into(),
            server_version: "16.1".into(),
            account: "auditor".into(),
            checks: vec![
                check("BT-DB-001", CheckStatus::Passed),
                check("BT-DB-006", CheckStatus::Findings { count: 1 }),
                check(
                    "BT-DB-005",
                    CheckStatus::Skipped {
                        reason: "permission denied".into(),
                    },
                ),
                check(
                    "BT-DB-009",
                    CheckStatus::NotApplicable {
                        reason: "not a file".into(),
                    },
                ),
            ],
            findings: vec![finding],
            warnings: vec!["certificate check off".into()],
        }
    }

    #[test]
    fn audit_view_lists_every_check_with_what_it_read_and_never_hides_skips() {
        let mut w = plain();
        write_audit(&mut w, &sample_audit()).unwrap();
        let out = text(w);
        assert!(out.contains("account:  auditor"), "{out}");
        assert!(out.contains("no table data is read"));
        assert!(out.contains("warning: certificate check off"));
        assert!(out.contains("[passed] BT-DB-001"));
        assert!(out.contains("[1 finding reported] BT-DB-006"));
        assert!(out.contains("[SKIPPED] BT-DB-005"));
        assert!(out.contains("note:  permission denied"));
        assert!(out.contains("[not applicable] BT-DB-009"));
        assert!(out.contains("reads: reads for BT-DB-005"));
        // A database finding has no line number.
        assert!(
            out.contains("at:       postgres://u:****@h/db#public.f  [postgres]"),
            "{out}"
        );
        assert!(!out.contains("#public.f:0"));
    }

    #[test]
    fn audit_json_has_status_checks_and_findings() {
        let json = audit_json(&sample_audit(), ScanStatus::Findings, Severity::Low).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["command"], "audit");
        assert_eq!(v["status"], "findings");
        assert_eq!(v["exit_code"], 1);
        assert_eq!(v["checks"][2]["status"]["state"], "skipped");
        assert_eq!(v["summary"]["checks_incomplete"], 1);
        assert_eq!(v["findings"][0]["line"], 0);
    }

    #[test]
    fn empty_findings_say_how_many_rules_ran() {
        let mut w = plain();
        write_findings(&mut w, &[parsed("a.sql", 0, 1)]).unwrap();
        let out = text(w);
        assert!(out.contains("none from the rules that ran"));
        assert!(out.contains("19 of 19 rules are implemented"));
    }

    #[test]
    fn status_lines_never_call_incomplete_clean() {
        let render = |s| {
            let mut w = plain();
            write_status(&mut w, s, Severity::Low).unwrap();
            text(w)
        };
        assert!(render(ScanStatus::Incomplete).contains("not a clean result"));
        assert!(render(ScanStatus::Incomplete).contains("exit code 4"));
        assert!(!render(ScanStatus::Incomplete).contains("CLEAN"));
        assert!(render(ScanStatus::Findings).contains("exit code 1"));
        assert!(render(ScanStatus::Clean).contains("CLEAN"));
    }

    #[test]
    fn scan_json_reports_status_summary_and_flat_findings() {
        let mut scan = parsed("a.sql", 0, 1);
        scan.findings = vec![sample_finding(Severity::High)];
        let json = scan_json(&[scan], None, ScanStatus::Findings, Severity::Low, None).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["status"], "findings");
        assert_eq!(v["exit_code"], 1);
        assert_eq!(v["dialect"], Value::Null);
        assert_eq!(v["summary"]["findings"], 1);
        assert_eq!(v["summary"]["findings_by_severity"]["high"], 1);
        assert_eq!(v["findings"][0]["rule_id"], "BT-SQL-004");
        assert_eq!(v["files"][0]["outcome"]["state"], "parsed");
        assert!(v["files"][0].get("findings").is_none());
        assert_eq!(v["rules_implemented"], 19);
    }

    #[test]
    fn config_is_shown_in_text_and_json() {
        let config =
            Config::parse("[python]\nsafe_functions = [\"clean\", \"utils.q\"]\n").unwrap();
        let mut w = plain();
        write_config(&mut w, Some("blacktoad.toml"), &config).unwrap();
        let out = text(w);
        assert!(
            out.contains("blacktoad.toml") && out.contains("clean, utils.q"),
            "{out}"
        );
        let mut w = plain();
        write_config(&mut w, None, &Config::default()).unwrap();
        assert!(text(w).is_empty());

        let json = scan_json(
            &[parsed("a.sql", 0, 1)],
            None,
            ScanStatus::Clean,
            Severity::Low,
            Some(("blacktoad.toml", &config)),
        )
        .unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["config"]["python"]["safe_functions"][1], "utils.q");
    }

    #[test]
    fn incomplete_json_has_no_clean_status() {
        let scan = parsed("a.sql", 1, 0);
        let json = scan_json(&[scan], None, ScanStatus::Incomplete, Severity::Low, None).unwrap();
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["status"], "incomplete");
        assert_eq!(v["summary"]["files_fully_analysed"], 0);
    }

    #[test]
    fn banner_contains_tagline() {
        let mut w = plain();
        write_banner(&mut w).unwrap();
        assert!(text(w).contains("Inspect. Analyse. Secure."));
    }
}
