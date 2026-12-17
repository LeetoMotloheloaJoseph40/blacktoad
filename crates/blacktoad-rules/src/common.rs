use blacktoad_core::rules;
use blacktoad_core::{Confidence, Dialect, Finding, Severity};

/// Per-file context shared by all rules.
pub struct Ctx<'a> {
    pub file: &'a str,
    pub source: &'a str,
    pub dialect: Dialect,
    /// `false` when `dialect` is only a default (Python findings about SQL
    /// whose dialect nobody chose or detected); findings then report none.
    pub dialect_known: bool,
}

/// Everything a rule decides; the rule's title comes from the catalogue so
/// titles can never drift from `rules list`.
pub struct Draft {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub line: u32,
    pub evidence: String,
    pub explanation: String,
    pub remediation: String,
    pub limitations: Vec<String>,
}

const MAX_EVIDENCE_CHARS: usize = 200;

impl Ctx<'_> {
    pub fn finding(&self, d: Draft) -> Finding {
        let title = rules::find(d.rule_id)
            .map(|r| r.title)
            .unwrap_or("Unknown rule");
        Finding {
            rule_id: d.rule_id.to_string(),
            title: title.to_string(),
            severity: d.severity,
            confidence: d.confidence,
            file: self.file.to_string(),
            line: d.line,
            dialect: self.dialect_known.then_some(self.dialect),
            evidence: d.evidence,
            explanation: d.explanation,
            remediation: d.remediation,
            limitations: d.limitations,
        }
    }

    /// The trimmed source text of a 1-based line, shortened for display.
    pub fn source_line(&self, line: u32) -> String {
        let idx = (line as usize).saturating_sub(1);
        let text = self.source.lines().nth(idx).unwrap_or("").trim();
        if text.chars().count() > MAX_EVIDENCE_CHARS {
            let cut: String = text.chars().take(MAX_EVIDENCE_CHARS).collect();
            format!("{cut}…")
        } else {
            text.to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_line_is_trimmed_and_one_based() {
        let ctx = Ctx {
            file: "f",
            source: "a\n  SELECT 1;  \nc",
            dialect: Dialect::Postgres,
            dialect_known: true,
        };
        assert_eq!(ctx.source_line(2), "SELECT 1;");
        assert_eq!(ctx.source_line(99), "");
    }

    #[test]
    fn long_lines_are_truncated_on_a_character_boundary() {
        let long = "é".repeat(500);
        let ctx = Ctx {
            file: "f",
            source: &long,
            dialect: Dialect::Postgres,
            dialect_known: true,
        };
        let out = ctx.source_line(1);
        assert_eq!(out.chars().count(), 201);
        assert!(out.ends_with('…'));
    }
}
