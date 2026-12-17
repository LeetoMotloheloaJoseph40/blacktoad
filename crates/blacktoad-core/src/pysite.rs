//! Facts reported by the Python analysis helper about calls that execute SQL.
//! These are plain data: the helper decides nothing about risk, the rule
//! engine does.

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct FileAnalysis {
    #[serde(default)]
    pub sites: Vec<ExecSite>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ExecSite {
    pub line: u32,
    pub column: u32,
    pub callee: String,
    pub method: String,
    pub query: Query,
    pub params: Params,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Query {
    /// The full SQL text when it contains no interpolated expression.
    pub literal: Option<String>,
    pub parts: Vec<Part>,
    /// Built up with `+=` before being executed.
    #[serde(default)]
    pub incremental: bool,
    /// Several assignments can reach the call (for example both branches of
    /// an `if`), so the text is not a single known string.
    #[serde(default)]
    pub alternatives: bool,
    /// Name of the variable that held the query, when one was followed.
    #[serde(default)]
    pub via: Option<String>,
    /// Set when the query text is built somewhere the helper cannot see.
    #[serde(default)]
    pub unresolved: Option<Unresolved>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Unresolved {
    Parameter,
    Call,
    Unknown,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Part {
    Text {
        value: String,
    },
    Expr {
        source: String,
        expr_kind: ExprKind,
        op: Op,
        #[serde(default)]
        guarded: bool,
        context: Context,
        /// What callers in the same file pass for a parameter.
        #[serde(default)]
        callers: Option<Callers>,
    },
}

/// Summary of the arguments that callers *in the same file* pass for a
/// parameter. Callers in other files are not visible.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Callers {
    pub count: usize,
    pub kinds: Vec<ExprKind>,
}

/// What an interpolated expression looks like.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExprKind {
    /// A literal, or a name bound once to a literal.
    Constant,
    /// `int(x)`, `float(x)`, `len(x)` and similar: cannot carry SQL.
    Cast,
    /// A lookup into a constant dictionary or list.
    Mapped,
    /// `sql.Identifier(x)`, `quote_ident(x)` and similar.
    Escaped,
    /// A parameter of the enclosing function.
    Param,
    /// Looks like request or command-line input.
    Request,
    Name,
    Attr,
    Subscript,
    Call,
    Other,
}

impl ExprKind {
    /// Values that cannot reasonably carry attacker-controlled SQL.
    pub fn is_safe(self) -> bool {
        matches!(
            self,
            ExprKind::Constant | ExprKind::Cast | ExprKind::Mapped | ExprKind::Escaped
        )
    }

    /// Values that look like they come from outside the program.
    pub fn is_untrusted_looking(self) -> bool {
        matches!(self, ExprKind::Param | ExprKind::Request)
    }
}

/// How the expression was spliced into the query text.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Fstring,
    Format,
    Percent,
    Concat,
    Join,
    Template,
    Replace,
}

/// Where in the SQL the expression lands.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Context {
    Value,
    Clause,
    Identifier,
    Limit,
    Unknown,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Params {
    pub present: bool,
    pub kind: ParamsKind,
    pub count: Option<usize>,
    pub keys: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ParamsKind {
    None,
    Tuple,
    List,
    Dict,
    Other,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserialises_a_helper_response() {
        let json = r#"{"sites":[{"line":3,"column":5,"callee":"cur.execute","method":"execute",
            "query":{"literal":null,"incremental":false,"via":null,"unresolved":null,"parts":[
              {"kind":"text","value":"SELECT * FROM t WHERE a = '"},
              {"kind":"expr","source":"n","expr_kind":"param","op":"fstring","guarded":false,"context":"value"}]},
            "params":{"present":false,"kind":"none","count":null,"keys":null}}]}"#;
        let a: FileAnalysis = serde_json::from_str(json).unwrap();
        assert_eq!(a.sites.len(), 1);
        assert!(matches!(
            &a.sites[0].query.parts[1],
            Part::Expr {
                expr_kind: ExprKind::Param,
                ..
            }
        ));
    }

    #[test]
    fn safe_and_untrusted_classification() {
        assert!(ExprKind::Cast.is_safe() && ExprKind::Mapped.is_safe());
        assert!(!ExprKind::Param.is_safe() && ExprKind::Param.is_untrusted_looking());
        assert!(!ExprKind::Name.is_untrusted_looking());
    }
}
