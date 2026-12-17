//! Result types shared between the parser, the CLI and the reporters. None of
//! these types depend on a SQL parser, so reporting stays decoupled from it.

use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::discovery::SourceKind;
use crate::{Dialect, ExitStatus, Finding, Severity};

/// Files larger than this are skipped (and reported) instead of being read.
pub const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticKind {
    /// The parser rejected the statement: invalid SQL, or SQL the parser does
    /// not support for the selected dialect. The two cannot be told apart.
    Syntax,
    /// The tokenizer failed (for example an unterminated string literal).
    Tokenizer,
    /// The statement is nested more deeply than the parser allows.
    RecursionLimit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub kind: DiagnosticKind,
    pub line: u32,
    pub column: u32,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DialectSource {
    /// Chosen by the user with `--dialect`.
    Explicit,
    /// Chosen by BlackToad by trying every supported dialect.
    Detected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParseSummary {
    pub dialect: Dialect,
    pub dialect_source: DialectSource,
    /// Dialects that parsed the whole file without diagnostics. Only
    /// populated when the dialect was detected.
    pub candidates: Vec<Dialect>,
    pub statements: usize,
    pub diagnostics: Vec<Diagnostic>,
}

impl ParseSummary {
    /// `true` only when every statement in the file was parsed. An incomplete
    /// parse must never be treated as "safe".
    pub fn is_complete(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FileOutcome {
    Parsed(ParseSummary),
    /// A Python file analysed by the Python helper.
    PythonAnalysed {
        /// Calls that execute SQL.
        execution_sites: usize,
        /// SQL string literals the SQL parser could not read.
        unparsed_sql: usize,
    },
    /// The file could not be read (too large, unreadable, wrong encoding).
    Skipped {
        reason: String,
    },
    /// No analyser exists for this file type yet.
    NotAnalysed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileScan {
    pub path: String,
    pub kind: SourceKind,
    pub outcome: FileOutcome,
    /// Serialised once, as a flat top-level list, by the JSON reporter.
    #[serde(skip)]
    pub findings: Vec<Finding>,
}

impl FileScan {
    /// `true` when every part of the file was checked by an analyser.
    pub fn is_fully_analysed(&self) -> bool {
        match &self.outcome {
            FileOutcome::Parsed(s) => s.is_complete(),
            FileOutcome::PythonAnalysed { unparsed_sql, .. } => *unparsed_sql == 0,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatus {
    /// At least one finding at or above the `--fail-on` threshold.
    Findings,
    /// No qualifying findings, but something was not fully analysed.
    Incomplete,
    /// Everything was analysed and nothing at or above the threshold was found.
    Clean,
}

impl ScanStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanStatus::Findings => "findings",
            ScanStatus::Incomplete => "incomplete",
            ScanStatus::Clean => "clean",
        }
    }

    pub fn exit_status(self) -> ExitStatus {
        match self {
            ScanStatus::Findings => ExitStatus::FindingsReported,
            ScanStatus::Incomplete => ExitStatus::Incomplete,
            ScanStatus::Clean => ExitStatus::Success,
        }
    }
}

/// Findings win over incompleteness; incompleteness wins over "clean".
pub fn scan_status(scans: &[FileScan], fail_on: Severity) -> ScanStatus {
    if scans
        .iter()
        .flat_map(|s| &s.findings)
        .any(|f| f.severity >= fail_on)
    {
        ScanStatus::Findings
    } else if scans.iter().any(|s| !s.is_fully_analysed()) {
        ScanStatus::Incomplete
    } else {
        ScanStatus::Clean
    }
}

/// Finding counts from most to least severe, including zero counts.
pub fn severity_counts(scans: &[FileScan]) -> Vec<(Severity, usize)> {
    [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ]
    .into_iter()
    .map(|sev| {
        let n = scans
            .iter()
            .flat_map(|s| &s.findings)
            .filter(|f| f.severity == sev)
            .count();
        (sev, n)
    })
    .collect()
}

/// Read a source file as UTF-8 text. Failures are returned as a human-readable
/// reason so one bad file never aborts a whole scan. A leading UTF-8 byte
/// order mark (common in files saved by Windows editors) is removed.
pub fn read_source_text(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot read file: {e}"))?;
    if meta.len() > MAX_SOURCE_BYTES {
        return Err(format!(
            "file is {} MiB, above the {} MiB limit",
            meta.len() / (1024 * 1024),
            MAX_SOURCE_BYTES / (1024 * 1024)
        ));
    }
    let bytes = fs::read(path).map_err(|e| format!("cannot read file: {e}"))?;
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return Err("file is UTF-16; only UTF-8 is supported (re-save it as UTF-8)".into());
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| "file is not valid UTF-8 and was skipped".to_string())?;
    Ok(text
        .strip_prefix('\u{feff}')
        .map(str::to_owned)
        .unwrap_or(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static N: AtomicUsize = AtomicUsize::new(0);

    fn write_temp(bytes: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "blacktoad-scan-{}-{}.sql",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn strips_utf8_bom() {
        let p = write_temp(b"\xEF\xBB\xBFSELECT 1;");
        assert_eq!(read_source_text(&p).unwrap(), "SELECT 1;");
        let _ = fs::remove_file(p);
    }

    #[test]
    fn rejects_utf16_with_clear_reason() {
        let p = write_temp(&[0xFF, 0xFE, b'S', 0]);
        assert!(read_source_text(&p).unwrap_err().contains("UTF-16"));
        let _ = fs::remove_file(p);
    }

    #[test]
    fn rejects_invalid_utf8() {
        let p = write_temp(&[b'S', 0xC3, 0x28]);
        assert!(read_source_text(&p).unwrap_err().contains("UTF-8"));
        let _ = fs::remove_file(p);
    }

    #[test]
    fn missing_file_is_a_reason_not_a_panic() {
        assert!(read_source_text(Path::new("no/such/file.sql")).is_err());
    }

    fn scan(outcome: FileOutcome, findings: Vec<Finding>) -> FileScan {
        FileScan {
            path: "a.sql".into(),
            kind: SourceKind::Sql,
            outcome,
            findings,
        }
    }

    fn parsed(diags: usize) -> FileOutcome {
        FileOutcome::Parsed(ParseSummary {
            dialect: Dialect::Postgres,
            dialect_source: DialectSource::Explicit,
            candidates: vec![],
            statements: 1,
            diagnostics: (0..diags)
                .map(|_| Diagnostic {
                    kind: DiagnosticKind::Syntax,
                    line: 1,
                    column: 1,
                    message: "x".into(),
                })
                .collect(),
        })
    }

    fn finding(sev: Severity) -> Finding {
        Finding {
            rule_id: "BT-SQL-004".into(),
            title: "t".into(),
            severity: sev,
            confidence: crate::Confidence::High,
            file: "a.sql".into(),
            line: 1,
            dialect: None,
            evidence: "e".into(),
            explanation: "x".into(),
            remediation: "r".into(),
            limitations: vec![],
        }
    }

    #[test]
    fn status_is_clean_only_when_fully_analysed_and_nothing_found() {
        assert_eq!(
            scan_status(&[scan(parsed(0), vec![])], Severity::Low),
            ScanStatus::Clean
        );
        assert_eq!(scan_status(&[], Severity::Low), ScanStatus::Clean);
    }

    #[test]
    fn python_files_are_fully_analysed_only_without_unparsed_sql() {
        let ok = scan(
            FileOutcome::PythonAnalysed {
                execution_sites: 2,
                unparsed_sql: 0,
            },
            vec![],
        );
        assert_eq!(scan_status(&[ok], Severity::Low), ScanStatus::Clean);
        let partial = scan(
            FileOutcome::PythonAnalysed {
                execution_sites: 2,
                unparsed_sql: 1,
            },
            vec![],
        );
        assert_eq!(
            scan_status(&[partial], Severity::Low),
            ScanStatus::Incomplete
        );
    }

    #[test]
    fn incomplete_parse_is_never_clean() {
        assert_eq!(
            scan_status(&[scan(parsed(1), vec![])], Severity::Low),
            ScanStatus::Incomplete
        );
        let skipped = scan(FileOutcome::Skipped { reason: "r".into() }, vec![]);
        assert_eq!(
            scan_status(&[skipped], Severity::Low),
            ScanStatus::Incomplete
        );
        let na = scan(FileOutcome::NotAnalysed { reason: "r".into() }, vec![]);
        assert_eq!(scan_status(&[na], Severity::Low), ScanStatus::Incomplete);
    }

    #[test]
    fn findings_respect_the_threshold_and_beat_incomplete() {
        let s = scan(parsed(1), vec![finding(Severity::Medium)]);
        assert_eq!(
            scan_status(std::slice::from_ref(&s), Severity::Medium),
            ScanStatus::Findings
        );
        assert_eq!(
            scan_status(std::slice::from_ref(&s), Severity::High),
            ScanStatus::Incomplete
        );
    }

    #[test]
    fn severity_counts_cover_every_level() {
        let s = scan(
            parsed(0),
            vec![finding(Severity::High), finding(Severity::High)],
        );
        let counts = severity_counts(&[s]);
        assert_eq!(counts.len(), 5);
        assert_eq!(counts[1], (Severity::High, 2));
    }

    #[test]
    fn outcome_serialises_with_state_tag() {
        let o = FileOutcome::Skipped { reason: "r".into() };
        let v = serde_json::to_value(o).unwrap();
        assert_eq!(v["state"], "skipped");
    }
}
