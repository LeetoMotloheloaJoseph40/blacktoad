//! SQL parsing engine built on SQLParser-rs.
//!
//! Design rules:
//! * Parsing never panics and never aborts a file on the first error. A bad
//!   statement produces a [`Diagnostic`] and parsing resumes after the next
//!   semicolon.
//! * A file with diagnostics is *incomplete*, never "safe". Later rules must
//!   check [`ParseOutcome::is_complete`] before trusting an empty result.
//! * Static analysis here has no database connection and executes nothing.

use blacktoad_core::scan::{Diagnostic, DiagnosticKind, DialectSource, ParseSummary};
use blacktoad_core::Dialect;
use sqlparser::ast::Statement;
use sqlparser::dialect::{Dialect as SqlDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::{Parser, ParserError};
use sqlparser::tokenizer::{Token, TokenWithSpan, Tokenizer};

/// A successfully parsed statement and the line it starts on (1-based).
#[derive(Debug, Clone)]
pub struct ParsedStatement {
    pub statement: Statement,
    pub line: u32,
}

#[derive(Debug, Clone)]
pub struct ParseOutcome {
    pub dialect: Dialect,
    pub dialect_source: DialectSource,
    pub candidates: Vec<Dialect>,
    pub statements: Vec<ParsedStatement>,
    pub diagnostics: Vec<Diagnostic>,
}

impl ParseOutcome {
    pub fn is_complete(&self) -> bool {
        self.diagnostics.is_empty()
    }

    pub fn summary(&self) -> ParseSummary {
        ParseSummary {
            dialect: self.dialect,
            dialect_source: self.dialect_source,
            candidates: self.candidates.clone(),
            statements: self.statements.len(),
            diagnostics: self.diagnostics.clone(),
        }
    }
}

fn sql_dialect(d: Dialect) -> Box<dyn SqlDialect> {
    match d {
        Dialect::Postgres => Box::new(PostgreSqlDialect {}),
        Dialect::MySql => Box::new(MySqlDialect {}),
        Dialect::Sqlite => Box::new(SQLiteDialect {}),
    }
}

/// Tokenize `sql` for token-level rules (constructs the parser rejects).
/// Returns the tokenizer's message on failure, such as an unterminated string.
pub fn tokenize(sql: &str, dialect: Dialect) -> Result<Vec<TokenWithSpan>, String> {
    let d = sql_dialect(dialect);
    Tokenizer::new(d.as_ref(), sql)
        .tokenize_with_location()
        .map_err(|e| e.message)
}

/// Parse with the dialect chosen by the user, or detect one when `None`.
pub fn parse_with(sql: &str, dialect: Option<Dialect>) -> ParseOutcome {
    match dialect {
        Some(d) => parse(sql, d),
        None => parse_detecting(sql),
    }
}

/// Parse `sql` with an explicitly chosen dialect.
pub fn parse(sql: &str, dialect: Dialect) -> ParseOutcome {
    let (statements, diagnostics) = parse_statements(sql, dialect);
    ParseOutcome {
        dialect,
        dialect_source: DialectSource::Explicit,
        candidates: Vec::new(),
        statements,
        diagnostics,
    }
}

/// Try every supported dialect and pick one.
///
/// Dialects that parse the whole input without diagnostics are the
/// *candidates*; the first candidate in the order PostgreSQL, MySQL, SQLite
/// is used. If none parses cleanly, the dialect with the fewest diagnostics is
/// used so the user still sees the most useful errors. Detection is a
/// heuristic: portable SQL parses under all three, and the candidate list
/// says so instead of pretending to know.
pub fn parse_detecting(sql: &str) -> ParseOutcome {
    let attempts: Vec<(Dialect, Vec<ParsedStatement>, Vec<Diagnostic>)> = Dialect::ALL
        .iter()
        .map(|&d| {
            let (s, diags) = parse_statements(sql, d);
            (d, s, diags)
        })
        .collect();

    let candidates: Vec<Dialect> = attempts
        .iter()
        .filter(|(_, _, diags)| diags.is_empty())
        .map(|(d, _, _)| *d)
        .collect();

    // `Dialect::ALL` is never empty, so the fallback is unreachable; it only
    // exists to avoid a panic path.
    let (dialect, statements, diagnostics) = attempts
        .into_iter()
        .min_by_key(|(_, _, diags)| diags.len())
        .unwrap_or((Dialect::Postgres, Vec::new(), Vec::new()));

    ParseOutcome {
        dialect,
        dialect_source: DialectSource::Detected,
        candidates,
        statements,
        diagnostics,
    }
}

fn to_u32(n: u64) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// sqlparser appends " at Line: N, Column: M" to its messages. Split it off so
/// the location can be reported separately.
fn split_location(message: &str) -> (String, Option<(u32, u32)>) {
    const MARK: &str = " at Line: ";
    let Some(pos) = message.rfind(MARK) else {
        return (message.to_string(), None);
    };
    let tail = &message[pos + MARK.len()..];
    let mut parts = tail.splitn(2, ", Column: ");
    let line = parts.next().and_then(|s| s.trim().parse::<u32>().ok());
    let col = parts.next().and_then(|s| s.trim().parse::<u32>().ok());
    match (line, col) {
        (Some(l), Some(c)) => (message[..pos].to_string(), Some((l, c))),
        _ => (message.to_string(), None),
    }
}

fn diagnostic_from_error(err: &ParserError, fallback: (u32, u32)) -> Diagnostic {
    match err {
        ParserError::RecursionLimitExceeded => Diagnostic {
            kind: DiagnosticKind::RecursionLimit,
            line: fallback.0,
            column: fallback.1,
            message: "statement is nested too deeply to parse".into(),
        },
        ParserError::TokenizerError(m) | ParserError::ParserError(m) => {
            let (message, loc) = split_location(m);
            let (line, column) = loc.unwrap_or(fallback);
            let kind = if matches!(err, ParserError::TokenizerError(_)) {
                DiagnosticKind::Tokenizer
            } else {
                DiagnosticKind::Syntax
            };
            Diagnostic {
                kind,
                line,
                column,
                message,
            }
        }
    }
}

fn parse_statements(sql: &str, dialect: Dialect) -> (Vec<ParsedStatement>, Vec<Diagnostic>) {
    let d = sql_dialect(dialect);
    let tokens = match Tokenizer::new(d.as_ref(), sql).tokenize_with_location() {
        Ok(t) => t,
        Err(e) => {
            let diag = Diagnostic {
                kind: DiagnosticKind::Tokenizer,
                line: to_u32(e.location.line),
                column: to_u32(e.location.column),
                message: e.message,
            };
            return (Vec::new(), vec![diag]);
        }
    };

    let mut parser = Parser::new(d.as_ref()).with_tokens_with_locations(tokens);
    let mut statements = Vec::new();
    let mut diagnostics = Vec::new();

    loop {
        while parser.consume_token(&Token::SemiColon) {}
        let next = parser.peek_token();
        if next.token == Token::EOF {
            break;
        }
        let start = (to_u32(next.span.start.line), to_u32(next.span.start.column));

        match parser.parse_statement() {
            Ok(statement) => {
                statements.push(ParsedStatement {
                    statement,
                    line: start.0,
                });
                let after = parser.peek_token();
                if after.token != Token::SemiColon && after.token != Token::EOF {
                    diagnostics.push(Diagnostic {
                        kind: DiagnosticKind::Syntax,
                        line: to_u32(after.span.start.line),
                        column: to_u32(after.span.start.column),
                        message: format!("Expected end of statement, found: {}", after.token),
                    });
                    skip_to_statement_end(&mut parser);
                }
            }
            Err(e) => {
                diagnostics.push(diagnostic_from_error(&e, start));
                skip_to_statement_end(&mut parser);
            }
        }
    }
    (statements, diagnostics)
}

/// Resynchronise after an error by consuming tokens through the next `;`.
/// Always consumes at least one token unless already at the end, so the
/// caller's loop cannot get stuck.
fn skip_to_statement_end(parser: &mut Parser<'_>) {
    loop {
        let t = parser.next_token();
        if t.token == Token::SemiColon || t.token == Token::EOF {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_safe_parameterised_query_in_all_dialects() {
        for d in Dialect::ALL {
            let o = parse("SELECT id FROM users WHERE id = $1 AND status = $2;", d);
            assert!(o.is_complete(), "{d}: {:?}", o.diagnostics);
            assert_eq!(o.statements.len(), 1);
        }
    }

    #[test]
    fn records_statement_start_lines() {
        let o = parse("SELECT 1;\n\n  SELECT 2;\nSELECT 3", Dialect::Postgres);
        let lines: Vec<u32> = o.statements.iter().map(|s| s.line).collect();
        assert_eq!(lines, vec![1, 3, 4]);
    }

    #[test]
    fn multiple_statements_are_all_parsed() {
        let o = parse("SELECT 1; DROP TABLE users; SELECT 2;", Dialect::Sqlite);
        assert!(o.is_complete());
        assert_eq!(o.statements.len(), 3);
    }

    #[test]
    fn malformed_sql_yields_diagnostic_with_location_and_is_not_complete() {
        let o = parse(
            "SELECT 1;\nSELEC * FROM users;\nSELECT 2;",
            Dialect::Postgres,
        );
        assert!(!o.is_complete());
        assert_eq!(o.diagnostics.len(), 1);
        assert_eq!(o.diagnostics[0].line, 2);
        assert_eq!(o.diagnostics[0].kind, DiagnosticKind::Syntax);
        assert!(!o.diagnostics[0].message.contains(" at Line:"));
        // Statements after the bad one are still parsed.
        assert_eq!(o.statements.len(), 2);
    }

    #[test]
    fn several_errors_are_all_reported() {
        let o = parse("SELEC 1;\nSELECT 2;\nFROM;\n", Dialect::Postgres);
        assert_eq!(o.diagnostics.len(), 2);
        assert_eq!(o.statements.len(), 1);
    }

    #[test]
    fn trailing_garbage_after_a_statement_is_reported() {
        let o = parse("SELECT 1 SELECT 2;", Dialect::Postgres);
        assert!(!o.is_complete());
    }

    #[test]
    fn unterminated_string_is_a_tokenizer_diagnostic() {
        let o = parse("SELECT 'oops;", Dialect::MySql);
        assert_eq!(o.statements.len(), 0);
        assert_eq!(o.diagnostics.len(), 1);
        assert_eq!(o.diagnostics[0].kind, DiagnosticKind::Tokenizer);
    }

    #[test]
    fn empty_and_whitespace_input_is_complete_with_no_statements() {
        for src in ["", "   \n\t", ";;;", "-- only a comment\n"] {
            let o = parse(src, Dialect::Postgres);
            assert!(o.is_complete(), "{src:?}");
            assert!(o.statements.is_empty());
        }
    }

    #[test]
    fn deep_nesting_does_not_crash() {
        let sql = format!("SELECT {}1{};", "(".repeat(5000), ")".repeat(5000));
        let o = parse(&sql, Dialect::Postgres);
        assert!(!o.is_complete());
        assert_eq!(o.diagnostics[0].kind, DiagnosticKind::RecursionLimit);
    }

    #[test]
    fn detection_reports_all_matching_candidates_for_portable_sql() {
        let o = parse_detecting("SELECT id FROM users WHERE id = 1;");
        assert_eq!(o.dialect_source, DialectSource::Detected);
        assert_eq!(o.candidates, Dialect::ALL.to_vec());
        assert_eq!(o.dialect, Dialect::Postgres);
    }

    #[test]
    fn detection_with_no_clean_dialect_keeps_diagnostics() {
        let o = parse_detecting("SELEC nonsense;");
        assert!(o.candidates.is_empty());
        assert!(!o.is_complete());
    }

    #[test]
    fn explicit_dialect_is_marked_explicit() {
        let o = parse_with("SELECT 1;", Some(Dialect::MySql));
        assert_eq!(o.dialect_source, DialectSource::Explicit);
        assert_eq!(o.dialect, Dialect::MySql);
    }

    #[test]
    fn large_input_parses_quickly_and_completely() {
        let mut sql = String::new();
        for i in 0..20_000 {
            sql.push_str(&format!("SELECT id, name FROM users WHERE id = {i};\n"));
        }
        let started = std::time::Instant::now();
        let o = parse(&sql, Dialect::Postgres);
        assert!(o.is_complete());
        assert_eq!(o.statements.len(), 20_000);
        assert!(
            started.elapsed().as_secs() < 30,
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn splits_location_from_message() {
        let (m, loc) = split_location("Expected: x, found: y at Line: 4, Column: 12");
        assert_eq!(m, "Expected: x, found: y");
        assert_eq!(loc, Some((4, 12)));
        assert_eq!(split_location("no location here").1, None);
    }
}
