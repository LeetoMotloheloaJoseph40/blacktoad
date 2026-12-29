//! Redaction of secrets in connection strings. Anything BlackToad prints,
//! logs or serialises that came from a connection setting must pass through
//! here first. When in doubt the functions over-redact rather than leak.

pub const MASK: &str = "****";

const SENSITIVE_KEYS: [&str; 9] = [
    "password",
    "passwd",
    "pwd",
    "pass",
    "secret",
    "token",
    "sslpassword",
    "sslkey",
    "apikey",
];

const DELIMS: [char; 4] = [' ', ';', '&', '?'];

fn is_sensitive_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase().replace(['-', '_'], "");
    SENSITIVE_KEYS.iter().any(|s| k == *s)
}

/// Redact passwords in URL userinfo (`scheme://user:pass@host`) and in
/// `key=value` pairs (libpq, ODBC and URL-query styles).
pub fn redact_connection_string(input: &str) -> String {
    redact_key_values(&redact_url_userinfo(input))
}

/// The secret values `redact_connection_string` would mask in `input`.
pub fn secrets(input: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    if let Some(scheme_end) = input.find("://") {
        let rest = &input[scheme_end + 3..];
        let head_end = rest.find(['?', '#']).unwrap_or(rest.len());
        let head = &rest[..head_end];
        if let Some(at) = head.rfind('@') {
            let userinfo = &head[..at];
            if let Some(colon) = userinfo.find(':') {
                found.push(userinfo[colon + 1..].to_string());
            }
        }
    }
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let start = i;
        while i < chars.len() && chars[i] != '=' && !DELIMS.contains(&chars[i]) {
            i += 1;
        }
        let key: String = chars[start..i].iter().collect();
        if i < chars.len() && chars[i] == '=' {
            i += 1;
            let value_start = i;
            if i < chars.len() && chars[i] == '\'' {
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    i += if chars[i] == '\\' { 2 } else { 1 };
                }
                i = (i + 1).min(chars.len());
            } else if i < chars.len() && chars[i] == '{' {
                while i < chars.len() && chars[i] != '}' {
                    i += 1;
                }
                i = (i + 1).min(chars.len());
            } else {
                while i < chars.len() && !is_value_end(chars[i], true) {
                    i += 1;
                }
            }
            if is_sensitive_key(&key) {
                let raw: String = chars[value_start..i.min(chars.len())].iter().collect();
                let trimmed = raw
                    .trim_matches(|c| c == '\'' || c == '{' || c == '}')
                    .to_string();
                found.push(raw);
                found.push(trimmed);
            }
        } else if i < chars.len() {
            i += 1;
        }
    }
    found.retain(|s| !s.is_empty());
    found.sort();
    found.dedup();
    found
}

/// Make an error message safe to show: the raw connection string is replaced
/// by its redacted form and any secret value inside it is masked, longest
/// first, wherever it appears.
pub fn scrub(message: &str, connection: &str) -> String {
    let mut out = message.replace(connection, &redact_connection_string(connection));
    let mut secrets = secrets(connection);
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for secret in secrets {
        out = out.replace(&secret, MASK);
    }
    out
}

fn redact_url_userinfo(input: &str) -> String {
    let Some(scheme_end) = input.find("://") else {
        return input.to_string();
    };
    let rest_start = scheme_end + 3;
    let rest = &input[rest_start..];
    // Everything before the last '@' ahead of any query/fragment is treated as
    // userinfo, so unescaped '/' or '@' inside a password cannot leak.
    let head_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let head = &rest[..head_end];
    let Some(at) = head.rfind('@') else {
        return input.to_string();
    };
    let userinfo = &head[..at];
    let Some(colon) = userinfo.find(':') else {
        return input.to_string();
    };
    let mut out = String::with_capacity(input.len());
    out.push_str(&input[..rest_start + colon + 1]);
    out.push_str(MASK);
    out.push_str(&input[rest_start + at..]);
    out
}

fn redact_key_values(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let start = i;
        while i < chars.len() && chars[i] != '=' && !DELIMS.contains(&chars[i]) {
            i += 1;
        }
        let key: String = chars[start..i].iter().collect();
        out.push_str(&key);
        if i < chars.len() && chars[i] == '=' {
            out.push('=');
            i += 1;
            let sensitive = is_sensitive_key(&key);
            let value_start = i;
            if i < chars.len() && chars[i] == '\'' {
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\\' {
                        i += 2;
                        continue;
                    }
                    if chars[i] == '\'' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                i = i.min(chars.len());
            } else if i < chars.len() && chars[i] == '{' {
                while i < chars.len() && chars[i] != '}' {
                    i += 1;
                }
                i = (i + 1).min(chars.len());
            } else {
                while i < chars.len() && !is_value_end(chars[i], sensitive) {
                    i += 1;
                }
            }
            if sensitive {
                out.push_str(MASK);
            } else {
                out.extend(&chars[value_start..i]);
            }
        } else if i < chars.len() {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Sensitive values may contain '?', which is only a delimiter between a URL
/// path and its query string.
fn is_value_end(c: char, sensitive: bool) -> bool {
    if sensitive {
        c == ' ' || c == ';' || c == '&'
    } else {
        DELIMS.contains(&c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaks(out: &str, secret: &str) -> bool {
        out.contains(secret)
    }

    #[test]
    fn redacts_url_password() {
        let out = redact_connection_string("postgres://admin:hunter2@db.example.com:5432/app");
        assert_eq!(out, "postgres://admin:****@db.example.com:5432/app");
    }

    #[test]
    fn redacts_url_password_with_special_characters() {
        let out = redact_connection_string("mysql://root:p@ss/w:rd@localhost/db");
        assert!(!leaks(&out, "p@ss"));
        assert!(!leaks(&out, "w:rd"));
        assert!(out.ends_with("@localhost/db"));
    }

    #[test]
    fn url_without_password_is_unchanged() {
        let u = "postgres://readonly@db.example.com/app";
        assert_eq!(redact_connection_string(u), u);
        let u = "postgres://db.example.com:5432/app";
        assert_eq!(redact_connection_string(u), u);
    }

    #[test]
    fn redacts_query_parameter_password() {
        let out = redact_connection_string("postgres://u@h/db?sslmode=require&password=s3cret&x=1");
        assert_eq!(out, "postgres://u@h/db?sslmode=require&password=****&x=1");
    }

    #[test]
    fn redacts_libpq_style() {
        let out = redact_connection_string("host=localhost user=app password=s3cret dbname=prod");
        assert_eq!(out, "host=localhost user=app password=**** dbname=prod");
    }

    #[test]
    fn redacts_quoted_value_with_spaces() {
        let out = redact_connection_string("host=h password='my secret pass' dbname=d");
        assert!(!leaks(&out, "secret"));
        assert!(out.ends_with("dbname=d"));
    }

    #[test]
    fn redacts_odbc_style_and_braces() {
        let out = redact_connection_string("Server=h;Database=d;Uid=u;Pwd=abc123;");
        assert_eq!(out, "Server=h;Database=d;Uid=u;Pwd=****;");
        let out = redact_connection_string("Server=h;PWD={a;b};Database=d");
        assert!(!leaks(&out, "a;b"));
        assert!(out.ends_with("Database=d"));
    }

    #[test]
    fn key_matching_ignores_case_and_separators() {
        let out = redact_connection_string("Password=a&SSL_PASSWORD=b");
        assert_eq!(out, "Password=****&SSL_PASSWORD=****");
    }

    #[test]
    fn password_containing_question_mark_does_not_leak_tail() {
        let out = redact_connection_string("host=h password=ab?cd user=u");
        assert!(!leaks(&out, "cd"));
    }

    #[test]
    fn plain_paths_are_unchanged_and_redaction_is_idempotent() {
        assert_eq!(redact_connection_string(r".\app.db"), r".\app.db");
        let once = redact_connection_string("postgres://u:pw@h/db");
        assert_eq!(redact_connection_string(&once), once);
    }

    #[test]
    fn finds_secrets_in_every_supported_form() {
        assert_eq!(secrets("postgres://u:hunter2@h/db"), vec!["hunter2"]);
        assert_eq!(secrets("mysql://u@h/db?password=abc&x=1"), vec!["abc"]);
        assert!(secrets("postgres://u@h/db").is_empty());
        assert!(secrets(r".\app.db").is_empty());
        let quoted = secrets("host=h password='my secret' user=u");
        assert!(quoted.contains(&"my secret".to_string()));
    }

    #[test]
    fn scrub_removes_urls_and_bare_secrets_from_messages() {
        let url = "postgres://admin:s3cr3t@db.example.com/app";
        let msg =
            format!("connect to {url} failed: password authentication failed (s3cr3t rejected)");
        let out = scrub(&msg, url);
        assert!(!out.contains("s3cr3t"), "{out}");
        assert!(out.contains("admin:****@db.example.com"));
        assert_eq!(scrub("no secrets here", url), "no secrets here");
    }

    #[test]
    fn handles_unterminated_quote_without_panicking() {
        let out = redact_connection_string("password='unterminated");
        assert!(!leaks(&out, "unterminated"));
    }
}
