//! Rendering. All terminal output is written through `anstream`, which strips
//! colour codes automatically for pipes, `NO_COLOR` and unsupported consoles.

use std::io::{self, Write};

use anstyle::{AnsiColor, Style};
use blacktoad_core::discovery::{Discovery, SourceKind};
use blacktoad_core::rules::{RuleInfo, RuleStatus};
use blacktoad_core::scan::{DialectSource, FileOutcome, FileScan};
use blacktoad_core::{Dialect, Severity, DEVELOPMENT_STAGE, VERSION};
use serde_json::json;

pub const BANNER: &str = r"  ____  _            _    _____              _
 | __ )| | __ _  ___| | _|_   _|__   __ _  __| |
 |  _ \| |/ _` |/ __| |/ / | |/ _ \ / _` |/ _` |
 | |_) | | (_| | (__|   <  | | (_) | (_| | (_| |
 |____/|_|\__,_|\___|_|\_\ |_|\___/ \__,_|\__,_|";

pub const TAGLINE: &str = "Inspect. Analyse. Secure.";

const MAX_LISTED_DIAGNOSTICS: usize = 20;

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

/// JSON emitted while the rule engine is unavailable. `status` and an empty
/// `findings` list must never be read as "no problems found".
pub fn scan_json(
    scans: &[FileScan],
    dialect: Option<Dialect>,
    reason: &str,
) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&json!({
        "tool": "blacktoad",
        "version": VERSION,
        "status": "analysis_unavailable",
        "reason": reason,
        "dialect": dialect,
        "files": scans,
        "findings": [],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use anstream::AutoStream;
    use blacktoad_core::discovery::SourceFile;
    use blacktoad_core::rules::RULES;
    use serde_json::Value;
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
        assert!(out.contains("10 rules catalogued"));
    }

    #[test]
    fn rules_json_is_valid_and_complete() {
        let v: Value = serde_json::from_str(&rules_json(RULES).unwrap()).unwrap();
        assert_eq!(v["rules"].as_array().unwrap().len(), 10);
        assert_eq!(v["rules"][0]["id"], "BT-SQL-001");
        assert_eq!(v["rules"][0]["default_severity"], "high");
    }

    fn parsed(path: &str, diags: usize, statements: usize) -> FileScan {
        use blacktoad_core::scan::{Diagnostic, DiagnosticKind, ParseSummary};
        FileScan {
            path: path.into(),
            kind: SourceKind::Sql,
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
    fn skipped_and_unanalysed_files_are_listed_with_reasons() {
        let scans = vec![
            FileScan {
                path: "a.sql".into(),
                kind: SourceKind::Sql,
                outcome: FileOutcome::Skipped {
                    reason: "too big".into(),
                },
            },
            FileScan {
                path: "b.py".into(),
                kind: SourceKind::Python,
                outcome: FileOutcome::NotAnalysed {
                    reason: "later".into(),
                },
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

    #[test]
    fn scan_json_never_looks_like_a_clean_scan() {
        let v: Value =
            serde_json::from_str(&scan_json(&[parsed("a.sql", 0, 1)], None, "why").unwrap())
                .unwrap();
        assert_eq!(v["status"], "analysis_unavailable");
        assert_eq!(v["dialect"], Value::Null);
        assert_eq!(v["files"][0]["outcome"]["state"], "parsed");
        assert_eq!(v["files"][0]["outcome"]["statements"], 1);
        assert_eq!(v["findings"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn banner_contains_tagline() {
        let mut w = plain();
        write_banner(&mut w).unwrap();
        assert!(text(w).contains("Inspect. Analyse. Secure."));
    }
}
