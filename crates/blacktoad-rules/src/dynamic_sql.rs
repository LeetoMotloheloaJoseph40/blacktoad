//! BT-SQL-003: dynamic SQL in procedural code.
//!
//! The parser rejects most of these constructs, so this rule scans the token
//! stream instead. Dollar-quoted bodies (PostgreSQL functions) are scanned
//! recursively. Comments and string contents are separate tokens and are
//! never mistaken for keywords.

use blacktoad_core::{Confidence, Finding, Severity};
use blacktoad_parser::tokenize;
use sqlparser::tokenizer::Token;

use crate::common::{Ctx, Draft};

const MAX_DEPTH: u32 = 3;
const LOOKAHEAD: usize = 80;

struct Tok {
    token: Token,
    line: u32,
}

fn word(t: &Tok) -> Option<String> {
    match &t.token {
        Token::Word(w) if w.quote_style.is_none() => Some(w.value.to_ascii_uppercase()),
        _ => None,
    }
}

/// Does the statement text after the keyword build SQL from parts?
fn builds_from_parts(rest: &[Tok]) -> bool {
    rest.iter()
        .take(LOOKAHEAD)
        .take_while(|t| t.token != Token::SemiColon)
        .any(|t| match &t.token {
            Token::StringConcat | Token::Plus | Token::AtSign | Token::Placeholder(_) => true,
            Token::Word(w) => {
                w.value.starts_with('@')
                    || matches!(
                        w.value.to_ascii_uppercase().as_str(),
                        "CONCAT" | "CONCAT_WS" | "FORMAT"
                    )
            }
            _ => false,
        })
}

fn construct_at(toks: &[Tok], i: usize) -> Option<&'static str> {
    let kw = word(&toks[i])?;
    let next = toks.get(i + 1);
    match kw.as_str() {
        "SP_EXECUTESQL" => Some("sp_executesql"),
        "EXEC" | "EXECUTE" if next.map(|t| t.token == Token::LParen).unwrap_or(false) => {
            Some("EXEC(...) with a computed string")
        }
        "EXECUTE" => {
            let n = next?;
            if word(n).as_deref() == Some("IMMEDIATE") {
                Some("EXECUTE IMMEDIATE")
            } else if matches!(
                n.token,
                Token::SingleQuotedString(_) | Token::DollarQuotedString(_)
            ) {
                Some("EXECUTE with a string")
            } else if word(n).as_deref() == Some("FORMAT")
                && toks
                    .get(i + 2)
                    .map(|t| t.token == Token::LParen)
                    .unwrap_or(false)
            {
                Some("EXECUTE format(...)")
            } else {
                None
            }
        }
        "PREPARE" if toks.get(i + 2).and_then(word).as_deref() == Some("FROM") => {
            Some("PREPARE ... FROM")
        }
        _ => None,
    }
}

fn scan(ctx: &Ctx, text: &str, base_line: u32, depth: u32, out: &mut Vec<Finding>) {
    let Ok(raw) = tokenize(text, ctx.dialect) else {
        return;
    };
    let toks: Vec<Tok> = raw
        .into_iter()
        .filter(|t| !matches!(t.token, Token::Whitespace(_)))
        .map(|t| Tok {
            line: base_line
                + u32::try_from(t.span.start.line)
                    .unwrap_or(u32::MAX)
                    .saturating_sub(1),
            token: t.token,
        })
        .collect();

    for i in 0..toks.len() {
        if let Token::DollarQuotedString(body) = &toks[i].token {
            if depth < MAX_DEPTH {
                scan(ctx, &body.value, toks[i].line, depth + 1, out);
            }
            continue;
        }
        let Some(construct) = construct_at(&toks, i) else {
            continue;
        };
        let dynamic = builds_from_parts(&toks[i + 1..]);
        let line = toks[i].line;
        out.push(ctx.finding(Draft {
            rule_id: "BT-SQL-003",
            severity: Severity::Medium,
            confidence: if dynamic { Confidence::Medium } else { Confidence::Low },
            line,
            evidence: format!("{}   [{construct}]", ctx.source_line(line)),
            explanation: format!(
                "`{construct}` runs SQL text that is assembled or chosen at run time. If any part of \
                 that text comes from a caller-supplied value, this is an injection path inside the \
                 database that parameterised application code cannot protect. {}",
                if dynamic {
                    "The statement builds its text from concatenation, a variable or a format call."
                } else {
                    "Only a fixed string literal was seen here, so the risk is lower."
                }
            ),
            remediation: "Prefer static SQL with parameters. When dynamic SQL is unavoidable, pass values \
                          as parameters (EXECUTE ... USING, sp_executesql with parameters, PREPARE ... \
                          USING) and quote identifiers with quote_ident, format('%I') or QUOTENAME after \
                          checking them against an allowlist."
                .into(),
            limitations: vec![
                "Found by scanning tokens, so it does not show whether the dynamic text can be controlled by an attacker".into(),
                "A file the tokenizer cannot read (for example an unterminated string) is not scanned; BT-SQL-010 reports that".into(),
            ],
        }));
    }
}

pub(crate) fn check(ctx: &Ctx) -> Vec<Finding> {
    let mut out = Vec::new();
    scan(ctx, ctx.source, 1, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use crate::test_util::{ids, run};
    use blacktoad_core::{Confidence, Dialect};

    fn dynamic_ids(sql: &str, d: Dialect) -> Vec<String> {
        run(sql, d)
            .into_iter()
            .filter(|f| f.rule_id == "BT-SQL-003")
            .map(|f| f.evidence)
            .collect()
    }

    #[test]
    fn flags_exec_with_concatenated_string() {
        let f = run("EXEC('SELECT * FROM ' + @table);", Dialect::Postgres);
        let hit: Vec<_> = f.iter().filter(|f| f.rule_id == "BT-SQL-003").collect();
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].confidence, Confidence::Medium);
    }

    #[test]
    fn flags_sp_executesql_and_execute_immediate() {
        assert_eq!(
            dynamic_ids("EXEC sp_executesql @sql;", Dialect::Postgres).len(),
            1
        );
        let f = run("EXECUTE IMMEDIATE 'SELECT ' || v;", Dialect::Postgres);
        assert!(ids(&f).contains(&"BT-SQL-003"));
    }

    #[test]
    fn flags_mysql_prepare_from_variable() {
        let sql = "SET @q = CONCAT('SELECT * FROM ', tbl);\nPREPARE stmt FROM @q;\nEXECUTE stmt;";
        let hits = dynamic_ids(sql, Dialect::MySql);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].contains("PREPARE stmt FROM @q"));
    }

    #[test]
    fn flags_postgres_execute_format_inside_dollar_quoted_body_with_correct_line() {
        let sql = "CREATE FUNCTION f(t text) RETURNS void AS $$\nBEGIN\n  EXECUTE format('DELETE FROM %I', t);\nEND;\n$$ LANGUAGE plpgsql;";
        let f: Vec<_> = run(sql, Dialect::Postgres)
            .into_iter()
            .filter(|f| f.rule_id == "BT-SQL-003")
            .collect();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].line, 3);
        assert!(f[0].evidence.contains("EXECUTE format"));
    }

    #[test]
    fn literal_only_dynamic_sql_is_low_confidence() {
        let f = run("EXECUTE IMMEDIATE 'TRUNCATE TABLE t';", Dialect::Postgres);
        let hit = f.iter().find(|f| f.rule_id == "BT-SQL-003").unwrap();
        assert_eq!(hit.confidence, Confidence::Low);
    }

    #[test]
    fn static_prepared_statements_are_not_flagged() {
        for sql in [
            "PREPARE s AS SELECT * FROM t WHERE id = $1;",
            "EXECUTE s(1);",
            "EXEC my_proc;",
            "EXECUTE stmt;",
        ] {
            assert!(dynamic_ids(sql, Dialect::Postgres).is_empty(), "{sql}");
        }
    }

    #[test]
    fn comments_and_string_contents_are_not_keywords() {
        let sql = "-- EXEC('x' + y)\nSELECT 'EXEC(1+1) and sp_executesql' FROM t;\n/* PREPARE a FROM @b */";
        assert!(dynamic_ids(sql, Dialect::Postgres).is_empty());
    }

    #[test]
    fn unreadable_input_does_not_panic_or_report_dynamic_sql() {
        assert!(dynamic_ids("EXEC('abc", Dialect::Postgres).is_empty());
    }
}
