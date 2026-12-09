//! Rendering. All terminal output is written through `anstream`, which strips
//! colour codes automatically for pipes, `NO_COLOR` and unsupported consoles.

use std::io::{self, Write};

use anstyle::{AnsiColor, Style};
use blacktoad_core::discovery::{Discovery, SourceKind};
use blacktoad_core::rules::{RuleInfo, RuleStatus};
use blacktoad_core::{Dialect, Severity, DEVELOPMENT_STAGE, VERSION};
use serde_json::{json, Value};

pub const BANNER: &str = r"  ____  _            _    _____              _
 | __ )| | __ _  ___| | _|_   _|__   __ _  __| |
 |  _ \| |/ _` |/ __| |/ / | |/ _ \ / _` |/ _` |
 | |_) | | (_| | (__|   <  | | (_) | (_| | (_| |
 |____/|_|\__,_|\___|_|\_\ |_|\___/ \__,_|\__,_|";

pub const TAGLINE: &str = "Inspect. Analyse. Secure.";

const MAX_LISTED_FILES: usize = 20;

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
    for f in d.files.iter().take(MAX_LISTED_FILES) {
        writeln!(w, "    [{}] {}", f.kind.as_str(), f.path.display())?;
    }
    if d.files.len() > MAX_LISTED_FILES {
        writeln!(w, "    ... and {} more", d.files.len() - MAX_LISTED_FILES)?;
    }
    writeln!(w)
}

/// JSON emitted when files were discovered but analysis is unavailable. The
/// `status` field makes it impossible to mistake this for a clean scan.
pub fn discovery_json(
    d: &Discovery,
    dialect: Option<Dialect>,
    reason: &str,
) -> Result<String, serde_json::Error> {
    let files: Vec<Value> = d
        .files
        .iter()
        .map(|f| json!({ "path": f.path.to_string_lossy(), "kind": f.kind.as_str() }))
        .collect();
    serde_json::to_string_pretty(&json!({
        "tool": "blacktoad",
        "version": VERSION,
        "status": "analysis_unavailable",
        "reason": reason,
        "dialect": dialect,
        "files": files,
        "findings": [],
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
        assert!(out.contains("10 rules catalogued"));
    }

    #[test]
    fn rules_json_is_valid_and_complete() {
        let v: Value = serde_json::from_str(&rules_json(RULES).unwrap()).unwrap();
        assert_eq!(v["rules"].as_array().unwrap().len(), 10);
        assert_eq!(v["rules"][0]["id"], "BT-SQL-001");
        assert_eq!(v["rules"][0]["default_severity"], "high");
    }

    #[test]
    fn discovery_output_caps_long_listings() {
        let d = Discovery {
            files: (0..25)
                .map(|i| SourceFile {
                    path: PathBuf::from(format!("f{i}.sql")),
                    kind: SourceKind::Sql,
                })
                .collect(),
        };
        let mut w = plain();
        write_discovery(&mut w, &d, Some(Dialect::Postgres)).unwrap();
        let out = text(w);
        assert!(out.contains("SQL files:    25"));
        assert!(out.contains("and 5 more"));
        assert!(out.contains("postgres"));
    }

    #[test]
    fn discovery_json_never_looks_like_a_clean_scan() {
        let v: Value =
            serde_json::from_str(&discovery_json(&Discovery::default(), None, "why").unwrap())
                .unwrap();
        assert_eq!(v["status"], "analysis_unavailable");
        assert_eq!(v["dialect"], Value::Null);
    }

    #[test]
    fn banner_contains_tagline() {
        let mut w = plain();
        write_banner(&mut w).unwrap();
        assert!(text(w).contains("Inspect. Analyse. Secure."));
    }
}
