//! Result types shared between the parser, the CLI and the reporters. None of
//! these types depend on a SQL parser, so reporting stays decoupled from it.

use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::discovery::SourceKind;
use crate::Dialect;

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

    #[test]
    fn outcome_serialises_with_state_tag() {
        let o = FileOutcome::Skipped { reason: "r".into() };
        let v = serde_json::to_value(o).unwrap();
        assert_eq!(v["state"], "skipped");
    }
}
