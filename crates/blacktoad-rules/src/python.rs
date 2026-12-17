//! Rules over SQL execution sites found in Python source.
//!
//! The Python helper reports facts (how the query text was built, what each
//! interpolated expression looks like, where it lands in the SQL, whether
//! parameters were bound). These rules decide what is worth reporting.
//!
//! * BT-SQL-001 / 002: untrusted-looking values spliced into the query text
//!   (interpolation: f-string, `.format`, `%`; concatenation: `+`, `join`).
//! * BT-SQL-006: dynamic table or column names that are not allowlisted.
//! * BT-SQL-007: placeholders that do not match the bound parameters.
//! * BT-SQL-008: interpolated values of unknown origin.
//! * BT-SQL-009: queries assembled in several steps, or built out of sight.
//! * BT-SQL-004 / 005 / 010: the SQL rules, applied to literal query strings.

use blacktoad_core::pysite::{
    Callers, Context, ExecSite, ExprKind, FileAnalysis, Op, Params, ParamsKind, Part, Unresolved,
};
use blacktoad_core::{Confidence, Dialect, Finding, Severity};
use blacktoad_parser::{parse_with, ParsedStatement};

use crate::common::{Ctx, Draft};
use crate::placeholders::{self, Style};
use crate::{stacked, tautology};

const BASE_LIMITS: [&str; 3] = [
    "Analysis is static: values are followed through local variables, and through callers only within the same file",
    "Recognised as safe: constants, int()/float() casts, lookups in constant dictionaries, psycopg2 sql.Identifier/Literal, and checks against an allowlist; other sanitising is not recognised",
    "The reported line is where the call starts",
];

pub struct PythonOutcome {
    pub findings: Vec<Finding>,
    /// Number of calls that execute SQL.
    pub execution_sites: usize,
    /// Literal SQL strings the SQL parser could not read.
    pub unparsed_sql: usize,
}

struct Dyn<'a> {
    source: &'a str,
    kind: ExprKind,
    op: Op,
    context: Context,
    /// Every caller in this file passes a safe value, so the parameter is
    /// probably internal. Callers in other files are not visible.
    demoted: bool,
    /// Callers in this file pass request-like data.
    promoted: bool,
}

/// Adjust a parameter's kind using what callers in the same file pass.
fn with_callers(kind: ExprKind, callers: &Option<Callers>) -> (ExprKind, bool, bool) {
    match (kind, callers) {
        (ExprKind::Param, Some(c)) if c.kinds.contains(&ExprKind::Request) => {
            (ExprKind::Request, false, true)
        }
        (ExprKind::Param, Some(c)) if c.count > 0 && c.kinds.iter().all(|k| k.is_safe()) => {
            (ExprKind::Name, true, false)
        }
        _ => (kind, false, false),
    }
}

fn caller_note(items: &[&Dyn]) -> String {
    if items.iter().any(|d| d.promoted) {
        " Callers in this file pass request data to this parameter.".into()
    } else if items.iter().all(|d| d.demoted) {
        " Every caller in this file passes a constant or a numeric cast, so the value is probably \
         internal; callers in other files are not visible."
            .into()
    } else {
        String::new()
    }
}

fn op_label(op: Op) -> &'static str {
    match op {
        Op::Fstring => "an f-string",
        Op::Format => "str.format()",
        Op::Percent => "% formatting",
        Op::Concat => "string concatenation",
        Op::Join => "str.join()",
        Op::Template => "string.Template",
        Op::Replace => "str.replace()",
    }
}

fn is_interpolation(op: Op) -> bool {
    matches!(
        op,
        Op::Fstring | Op::Format | Op::Percent | Op::Template | Op::Replace
    )
}

fn kind_label(kind: ExprKind) -> &'static str {
    match kind {
        ExprKind::Param => "a parameter of the enclosing function",
        ExprKind::Request => "request or command-line input",
        ExprKind::Name => "a variable of unknown origin",
        ExprKind::Attr => "an attribute of unknown origin",
        ExprKind::Subscript => "an item lookup of unknown origin",
        ExprKind::Call => "the result of a call",
        _ => "an expression of unknown origin",
    }
}

fn join_sources(items: &[&Dyn]) -> String {
    let mut seen: Vec<&str> = Vec::new();
    for d in items {
        if !seen.contains(&d.source) {
            seen.push(d.source);
        }
    }
    seen.iter()
        .map(|s| format!("`{s}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn limits(extra: &[&str]) -> Vec<String> {
    BASE_LIMITS
        .iter()
        .chain(extra.iter())
        .map(|s| s.to_string())
        .collect()
}

const BIND_FIX: &str = "Pass values as bound parameters instead of building the SQL text: \
     cursor.execute(\"... WHERE name = %s\", (name,)) (use your driver's placeholder: ?, %s or :name).";

fn dynamic_findings(ctx: &Ctx, site: &ExecSite, out: &mut Vec<Finding>) {
    let dyns: Vec<Dyn> = site
        .query
        .parts
        .iter()
        .filter_map(|p| match p {
            Part::Expr {
                source,
                expr_kind,
                op,
                guarded,
                context,
                callers,
            } if !guarded && !expr_kind.is_safe() => {
                let (kind, demoted, promoted) = with_callers(*expr_kind, callers);
                Some(Dyn {
                    source,
                    kind,
                    op: *op,
                    context: *context,
                    demoted,
                    promoted,
                })
            }
            _ => None,
        })
        .collect();
    let line = site.line;
    let evidence = |note: String| format!("{}   [{note}]", ctx.source_line(line));
    let mut specific = false;

    // BT-SQL-006: identifiers cannot be bound, so they need an allowlist.
    let idents: Vec<&Dyn> = dyns
        .iter()
        .filter(|d| d.context == Context::Identifier)
        .collect();
    if !idents.is_empty() {
        specific = true;
        let confidence = if idents.iter().any(|d| d.kind == ExprKind::Request) {
            Confidence::High
        } else if idents.iter().any(|d| d.kind == ExprKind::Param) {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        out.push(ctx.finding(Draft {
            rule_id: "BT-SQL-006",
            severity: if idents.iter().all(|d| d.demoted) {
                Severity::Info
            } else {
                Severity::High
            },
            confidence,
            line,
            evidence: evidence(format!("{} used as a table or column name via {}", join_sources(&idents), op_label(idents[0].op))),
            explanation: format!(
                "{} is placed where SQL expects a table or column name ({}). Names cannot be passed as \
                 bound parameters, so whoever controls this value controls which table or column is used \
                 and can often inject SQL.{}",
                join_sources(&idents),
                kind_label(idents[0].kind),
                caller_note(&idents)
            ),
            remediation: "Check the value against a fixed allowlist before using it (`if col not in ALLOWED: raise ...`), \
                          or map it through a dictionary of known names. If it must be dynamic, quote it with the driver's \
                          identifier quoting (for example psycopg2's sql.Identifier)."
                .into(),
            limitations: limits(&["An allowlist check is recognised only when it tests the same variable before the call"]),
        }));
    }

    // BT-SQL-001 / 002: untrusted-looking values spliced into the text.
    let rest: Vec<&Dyn> = dyns
        .iter()
        .filter(|d| d.context != Context::Identifier)
        .collect();
    for (interp, rule_id) in [(true, "BT-SQL-001"), (false, "BT-SQL-002")] {
        let group: Vec<&Dyn> = rest
            .iter()
            .copied()
            .filter(|d| d.kind.is_untrusted_looking() && is_interpolation(d.op) == interp)
            .collect();
        if group.is_empty() {
            continue;
        }
        specific = true;
        let confidence = if group.iter().any(|d| d.kind == ExprKind::Request) {
            Confidence::High
        } else {
            Confidence::Medium
        };
        out.push(ctx.finding(Draft {
            rule_id,
            severity: Severity::High,
            confidence,
            line,
            evidence: evidence(format!("{} spliced in with {}", join_sources(&group), op_label(group[0].op))),
            explanation: format!(
                "The query text is built with {}, and {} ({}) is inserted into it. An input such as \
                 `x' OR '1'='1` would change what the query means. Whether it is exploitable depends on \
                 where the value comes from.{}",
                op_label(group[0].op),
                join_sources(&group),
                kind_label(group[0].kind),
                caller_note(&group)
            ),
            remediation: BIND_FIX.into(),
            limitations: limits(&[]),
        }));
    }

    if specific {
        return;
    }
    let unknown: Vec<&Dyn> = rest;
    if !unknown.is_empty() {
        let complex = site.query.incremental
            || unknown
                .iter()
                .any(|d| matches!(d.op, Op::Join | Op::Template | Op::Replace));
        if complex {
            out.push(ctx.finding(Draft {
                rule_id: "BT-SQL-009",
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                line,
                evidence: evidence(format!(
                    "query assembled in several steps; non-constant parts: {}",
                    join_sources(&unknown)
                )),
                explanation: "The query is put together in several steps (appending with +=, join(), \
                              string.Template or replace()) from parts BlackToad cannot show to be constant. \
                              Each step needs its own care, and it is easy to leave one value unbound."
                    .into(),
                remediation: "Build the conditions as a list of constant SQL fragments with one placeholder each, keep the \
                              values in a separate list, join the fragments, and execute with the values bound: \
                              clauses.append(\"name = ?\"); params.append(name)."
                    .into(),
                limitations: limits(&["Only the last plain assignment before the call is followed"]),
            }));
        } else {
            out.push(ctx.finding(Draft {
                rule_id: "BT-SQL-008",
                severity: if unknown.iter().all(|d| d.demoted) {
                    Severity::Info
                } else {
                    Severity::Medium
                },
                confidence: Confidence::Low,
                line,
                evidence: evidence(format!("{} spliced in with {}", join_sources(&unknown), op_label(unknown[0].op))),
                explanation: format!(
                    "The query text contains {}, whose origin BlackToad could not determine ({}). If a user \
                     can influence it, this is an injection path; if it is a trusted internal value, it is not.{}",
                    join_sources(&unknown),
                    kind_label(unknown[0].kind),
                    caller_note(&unknown)
                ),
                remediation: BIND_FIX.into(),
                limitations: limits(&[]),
            }));
        }
    }
}

fn unresolved_finding(ctx: &Ctx, site: &ExecSite, out: &mut Vec<Finding>) {
    let Some(reason) = site.query.unresolved else {
        return;
    };
    if site.params.present {
        return; // bound parameters suggest the caller is using the API as intended
    }
    let why = match reason {
        Unresolved::Parameter => "is a parameter of the enclosing function",
        Unresolved::Call => "is the result of a function call",
        Unresolved::Unknown => "comes from somewhere BlackToad cannot follow",
    };
    out.push(ctx.finding(Draft {
        rule_id: "BT-SQL-009",
        severity: Severity::Info,
        confidence: Confidence::Low,
        line: site.line,
        evidence: format!("{}   [query text {why}]", ctx.source_line(site.line)),
        explanation: format!(
            "The SQL text passed to {}() {why}, so how it was built could not be checked here. Callers \
             of this function may pass unsafe text.",
            site.method
        ),
        remediation: "Check the places that build this text, or pass values to execute() as bound parameters.".into(),
        limitations: limits(&["Reported as information only because the construction is not visible"]),
    }));
}

fn param_count_label(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

fn mismatch_message(
    style: Style,
    expected: usize,
    names: &[String],
    params: &Params,
) -> Option<String> {
    match style {
        Style::Qmark | Style::Format | Style::Numeric => match params.kind {
            ParamsKind::None => Some(format!(
                "{} but no parameters are passed",
                param_count_label(expected, "placeholder")
            )),
            ParamsKind::Tuple | ParamsKind::List => match params.count {
                Some(c) if c != expected => Some(format!(
                    "{} but {} passed",
                    param_count_label(expected, "placeholder"),
                    param_count_label(c, "parameter")
                )),
                _ => None,
            },
            ParamsKind::Dict => {
                Some("positional placeholders but the parameters are a mapping".into())
            }
            ParamsKind::Other => None,
        },
        Style::Named | Style::Pyformat => match params.kind {
            ParamsKind::None => Some("named placeholders but no parameters are passed".into()),
            ParamsKind::Tuple | ParamsKind::List => {
                Some("named placeholders but the parameters are a sequence".into())
            }
            ParamsKind::Dict => {
                let keys = params.keys.as_ref()?;
                let missing: Vec<&String> = names.iter().filter(|n| !keys.contains(n)).collect();
                if missing.is_empty() {
                    None
                } else {
                    Some(format!(
                        "no value for placeholder{} {}",
                        if missing.len() == 1 { "" } else { "s" },
                        missing
                            .iter()
                            .map(|m| format!("`{m}`"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                }
            }
            ParamsKind::Other => None,
        },
    }
}

fn placeholder_finding(ctx: &Ctx, site: &ExecSite, sql: &str, out: &mut Vec<Finding>) {
    if matches!(site.method.as_str(), "executescript" | "text") {
        return;
    }
    if site.method.starts_with("read_sql") && !site.params.present {
        return; // the second positional argument there is the connection
    }
    let found = placeholders::scan(sql);
    let Some(style) = found.style() else { return };
    let names = match style {
        Style::Named => placeholders::unique(&found.named),
        Style::Pyformat => placeholders::unique(&found.pyformat),
        _ => Vec::new(),
    };
    let Some(problem) = mismatch_message(style, found.expected(style), &names, &site.params) else {
        return;
    };
    out.push(ctx.finding(Draft {
        rule_id: "BT-SQL-007",
        severity: Severity::Low,
        confidence: Confidence::High,
        line: site.line,
        evidence: format!("{}   [{problem}]", ctx.source_line(site.line)),
        explanation: format!(
            "The SQL text and the bound parameters do not line up: {problem}. The driver will raise an \
             error at run time, or bind the wrong values, and the mismatch often means the query was \
             edited without updating its parameters."
        ),
        remediation: "Make the number (or names) of placeholders match the values passed, and prefer named \
                      placeholders for queries with many values."
            .into(),
        limitations: vec![
            "Compared only for string literals whose parameters are written inline (a tuple, list or dict)".into(),
            "Mixed placeholder styles in one query are not compared".into(),
            "The placeholder style a driver accepts is not checked".into(),
        ],
    }));
}

/// Apply the SQL rules to a literal query. Returns false when it cannot be parsed.
fn embedded_sql(
    ctx: &Ctx,
    site: &ExecSite,
    sql: &str,
    dialect: Option<Dialect>,
    out: &mut Vec<Finding>,
) -> bool {
    let mut outcome = parse_with(&placeholders::normalise(sql), dialect);
    let ectx = Ctx {
        file: ctx.file,
        source: ctx.source,
        dialect: outcome.dialect,
        dialect_known: true,
    };
    if !outcome.is_complete() {
        let d = &outcome.diagnostics[0];
        out.push(ectx.finding(Draft {
            rule_id: "BT-SQL-010",
            severity: Severity::Info,
            confidence: Confidence::High,
            line: site.line,
            evidence: format!("{}   [{}]", ctx.source_line(site.line), d.message),
            explanation: format!(
                "BlackToad could not read this SQL string under the {} dialect. It may be invalid or use \
                 syntax the parser does not support, so the SQL rules did not check it.",
                outcome.dialect
            ),
            remediation: "Check that the right --dialect was used, and review the statement manually.".into(),
            limitations: vec!["Invalid SQL and unsupported SQL cannot be told apart".into()],
        }));
        return false;
    }
    // All statements of one string belong to one execute() call.
    let statements: Vec<ParsedStatement> = outcome
        .statements
        .drain(..)
        .map(|s| ParsedStatement {
            statement: s.statement,
            line: site.line,
        })
        .collect();
    outcome.statements = statements;
    out.extend(tautology::check(&ectx, &outcome));
    if site.method != "executescript" {
        out.extend(stacked::check(&ectx, &outcome, true));
    }
    true
}

/// Run every rule over the SQL execution sites of one Python file.
pub fn analyse_python(
    file: &str,
    source: &str,
    analysis: &FileAnalysis,
    dialect: Option<Dialect>,
) -> PythonOutcome {
    let ctx = Ctx {
        file,
        source,
        dialect: dialect.unwrap_or(Dialect::Postgres),
        dialect_known: dialect.is_some(),
    };
    let mut findings = Vec::new();
    let mut unparsed_sql = 0;
    for site in &analysis.sites {
        dynamic_findings(&ctx, site, &mut findings);
        unresolved_finding(&ctx, site, &mut findings);
        if let Some(sql) = &site.query.literal {
            placeholder_finding(&ctx, site, sql, &mut findings);
            if !embedded_sql(&ctx, site, sql, dialect, &mut findings) {
                unparsed_sql += 1;
            }
        }
    }
    findings.sort_by(|a, b| (a.line, &a.rule_id).cmp(&(b.line, &b.rule_id)));
    findings.dedup();
    PythonOutcome {
        findings,
        execution_sites: analysis.sites.len(),
        unparsed_sql,
    }
}
