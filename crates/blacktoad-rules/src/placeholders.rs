//! Finding bind-parameter placeholders in SQL text, for BT-SQL-007, and
//! normalising Python-style placeholders so the SQL parser can read them.

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Placeholders {
    pub qmark: usize,
    pub format: usize,
    pub numeric_max: usize,
    pub named: Vec<String>,
    pub pyformat: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Style {
    Qmark,
    Format,
    Numeric,
    Named,
    Pyformat,
}

impl Placeholders {
    /// The single placeholder style in use, or `None` when there are none or
    /// the styles are mixed (which cannot be judged reliably).
    pub fn style(&self) -> Option<Style> {
        let used = [
            (self.qmark > 0, Style::Qmark),
            (self.format > 0, Style::Format),
            (self.numeric_max > 0, Style::Numeric),
            (!self.named.is_empty(), Style::Named),
            (!self.pyformat.is_empty(), Style::Pyformat),
        ];
        let mut it = used.iter().filter(|(on, _)| *on);
        match (it.next(), it.next()) {
            (Some((_, style)), None) => Some(*style),
            _ => None,
        }
    }

    /// Number of distinct values the placeholders expect.
    pub fn expected(&self, style: Style) -> usize {
        match style {
            Style::Qmark => self.qmark,
            Style::Format => self.format,
            Style::Numeric => self.numeric_max,
            Style::Named => unique(&self.named).len(),
            Style::Pyformat => unique(&self.pyformat).len(),
        }
    }
}

pub(crate) fn unique(names: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in names {
        if !out.contains(n) {
            out.push(n.clone());
        }
    }
    out
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

const FORMAT_CONVERSIONS: &str = "sdifrxXeEgGcoa";

/// Scan SQL for placeholders, skipping string literals, quoted identifiers
/// and comments.
pub(crate) fn scan(sql: &str) -> Placeholders {
    let c: Vec<char> = sql.chars().collect();
    let mut out = Placeholders::default();
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '\'' | '"' => {
                let quote = c[i];
                i += 1;
                while i < c.len() {
                    if c[i] == quote {
                        if c.get(i + 1) == Some(&quote) {
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                i += 1;
            }
            '-' if c.get(i + 1) == Some(&'-') => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            '/' if c.get(i + 1) == Some(&'*') => {
                i += 2;
                while i + 1 < c.len() && !(c[i] == '*' && c[i + 1] == '/') {
                    i += 1;
                }
                i += 2;
            }
            '?' => {
                if !matches!(c.get(i + 1), Some('|') | Some('&')) {
                    out.qmark += 1;
                }
                i += 1;
            }
            '%' => match c.get(i + 1) {
                Some('%') => i += 2,
                Some('(') => {
                    let mut j = i + 2;
                    let mut name = String::new();
                    while j < c.len() && c[j] != ')' {
                        name.push(c[j]);
                        j += 1;
                    }
                    if j + 1 < c.len() && FORMAT_CONVERSIONS.contains(c[j + 1]) {
                        out.pyformat.push(name);
                        i = j + 2;
                    } else {
                        i += 1;
                    }
                }
                Some(ch) if FORMAT_CONVERSIONS.contains(*ch) => {
                    out.format += 1;
                    i += 2;
                }
                _ => i += 1,
            },
            ':' => {
                let prev = if i > 0 { Some(c[i - 1]) } else { None };
                match c.get(i + 1) {
                    Some(':') => i += 2,
                    Some(d) if d.is_ascii_digit() && !prev.map(is_ident).unwrap_or(false) => {
                        let mut j = i + 1;
                        let mut n = 0usize;
                        while j < c.len() && c[j].is_ascii_digit() {
                            n = n
                                .saturating_mul(10)
                                .saturating_add(c[j] as usize - '0' as usize);
                            j += 1;
                        }
                        out.numeric_max = out.numeric_max.max(n);
                        i = j;
                    }
                    Some(a) if is_ident_start(*a) && !prev.map(is_ident).unwrap_or(false) => {
                        let mut j = i + 1;
                        let mut name = String::new();
                        while j < c.len() && is_ident(c[j]) {
                            name.push(c[j]);
                            j += 1;
                        }
                        out.named.push(name);
                        i = j;
                    }
                    _ => i += 1,
                }
            }
            '$' if c.get(i + 1).map(|d| d.is_ascii_digit()).unwrap_or(false) => {
                let mut j = i + 1;
                let mut n = 0usize;
                while j < c.len() && c[j].is_ascii_digit() {
                    n = n
                        .saturating_mul(10)
                        .saturating_add(c[j] as usize - '0' as usize);
                    j += 1;
                }
                out.numeric_max = out.numeric_max.max(n);
                i = j;
            }
            _ => i += 1,
        }
    }
    out
}

/// Rewrite Python DB-API placeholders into forms the SQL parser accepts:
/// `%s` becomes `?`, `%(name)s` becomes `:name`, `%%` becomes `%`. Text inside
/// string literals is left alone.
pub(crate) fn normalise(sql: &str) -> String {
    let c: Vec<char> = sql.chars().collect();
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '\'' | '"' => {
                let quote = c[i];
                out.push(quote);
                i += 1;
                while i < c.len() {
                    out.push(c[i]);
                    if c[i] == quote {
                        if c.get(i + 1) == Some(&quote) {
                            out.push(quote);
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            '%' => match c.get(i + 1) {
                Some('%') => {
                    out.push('%');
                    i += 2;
                }
                Some('(') => {
                    let mut j = i + 2;
                    let mut name = String::new();
                    while j < c.len() && c[j] != ')' {
                        name.push(c[j]);
                        j += 1;
                    }
                    if j + 1 < c.len() && FORMAT_CONVERSIONS.contains(c[j + 1]) {
                        out.push(':');
                        out.push_str(&name);
                        i = j + 2;
                    } else {
                        out.push('%');
                        i += 1;
                    }
                }
                Some(ch) if FORMAT_CONVERSIONS.contains(*ch) => {
                    out.push('?');
                    i += 2;
                }
                _ => {
                    out.push('%');
                    i += 1;
                }
            },
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_each_style() {
        assert_eq!(scan("SELECT ?, ? FROM t WHERE a = ?").qmark, 3);
        assert_eq!(scan("SELECT %s, %s").format, 2);
        assert_eq!(scan("SELECT $1, $2, $2").numeric_max, 2);
        assert_eq!(scan("SELECT :a, :b, :a").named, vec!["a", "b", "a"]);
        assert_eq!(scan("SELECT %(x)s, %(y)s").pyformat, vec!["x", "y"]);
    }

    #[test]
    fn ignores_strings_comments_casts_and_escapes() {
        let p = scan("SELECT '?' , \"%s\", a::int, 100%% -- ?\n FROM t /* %s */ WHERE x = %s");
        assert_eq!((p.qmark, p.format, p.named.len()), (0, 1, 0));
        assert_eq!(scan("SELECT 'it''s ?' , ?").qmark, 1);
    }

    #[test]
    fn style_is_none_when_absent_or_mixed() {
        assert_eq!(scan("SELECT 1").style(), None);
        assert_eq!(scan("SELECT ?, %s").style(), None);
        assert_eq!(scan("SELECT ?, ?").style(), Some(Style::Qmark));
    }

    #[test]
    fn expected_counts_distinct_named_values() {
        let p = scan("SELECT :a, :a, :b");
        assert_eq!(p.expected(Style::Named), 2);
    }

    #[test]
    fn jsonb_question_operators_are_not_placeholders() {
        assert_eq!(scan("SELECT data ?| array['a'] FROM t").qmark, 0);
    }

    #[test]
    fn normalise_makes_python_placeholders_parseable() {
        assert_eq!(normalise("a = %s AND b = %(n)s"), "a = ? AND b = :n");
        assert_eq!(
            normalise("LIKE 'x%s' AND c LIKE '50%%'"),
            "LIKE 'x%s' AND c LIKE '50%%'"
        );
        assert_eq!(normalise("SELECT 100%% FROM t"), "SELECT 100% FROM t");
    }
}
