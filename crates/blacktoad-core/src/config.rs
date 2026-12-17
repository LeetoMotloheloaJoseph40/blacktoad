//! Optional `blacktoad.toml` configuration.
//!
//! ```toml
//! [python]
//! safe_functions = ["clean_identifier", "utils.quote_name"]
//! ```
//!
//! `safe_functions` declares that the *result* of these functions is safe to
//! interpolate into SQL. That is a trust decision which silences findings, so
//! BlackToad prints the configuration it used on every scan.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{BlackToadError, Result};

pub const DEFAULT_CONFIG_FILE: &str = "blacktoad.toml";

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub python: PythonConfig,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PythonConfig {
    #[serde(default)]
    pub safe_functions: Vec<String>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        let config: Config = toml::from_str(text)
            .map_err(|e| BlackToadError::InvalidInput(format!("invalid configuration: {e}")))?;
        for name in &config.python.safe_functions {
            let valid = !name.is_empty()
                && !name.starts_with('.')
                && !name.ends_with('.')
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
            if !valid {
                return Err(BlackToadError::InvalidInput(format!(
                    "invalid configuration: '{name}' is not a function name \
                     (use names such as clean_name or utils.clean_name)"
                )));
            }
        }
        Ok(config)
    }

    pub fn load(path: &Path) -> Result<Config> {
        let text = fs::read_to_string(path).map_err(|source| BlackToadError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Config::parse(&text).map_err(|e| match e {
            BlackToadError::InvalidInput(m) => {
                BlackToadError::InvalidInput(format!("{} ({})", m, path.display()))
            }
            other => other,
        })
    }

    /// The explicit file if given, otherwise `blacktoad.toml` in `dir` when it
    /// exists. Returns the path that was used.
    pub fn resolve(explicit: Option<&Path>, dir: &Path) -> Result<Option<(PathBuf, Config)>> {
        if let Some(path) = explicit {
            return Ok(Some((path.to_path_buf(), Config::load(path)?)));
        }
        let candidate = dir.join(DEFAULT_CONFIG_FILE);
        if candidate.is_file() {
            let config = Config::load(&candidate)?;
            return Ok(Some((candidate, config)));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_safe_functions() {
        let c = Config::parse("[python]\nsafe_functions = [\"clean\", \"utils.quote_name\"]\n")
            .unwrap();
        assert_eq!(c.python.safe_functions, vec!["clean", "utils.quote_name"]);
    }

    #[test]
    fn empty_file_and_missing_sections_are_valid() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
        assert_eq!(Config::parse("[python]\n").unwrap(), Config::default());
    }

    #[test]
    fn unknown_keys_are_rejected_so_typos_are_noticed() {
        let e = Config::parse("[python]\nsafe_function = [\"x\"]\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("invalid configuration"), "{e}");
        assert!(Config::parse("[other]\nx = 1\n").is_err());
    }

    #[test]
    fn invalid_function_names_are_rejected() {
        for bad in ["", "a b", "x()", ".x", "x.", "x;y"] {
            let text = format!("[python]\nsafe_functions = [\"{bad}\"]\n");
            assert!(Config::parse(&text).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn syntax_errors_report_a_location() {
        let e = Config::parse("[python\nsafe_functions = 1")
            .unwrap_err()
            .to_string();
        assert!(e.contains("line 1"), "{e}");
    }

    #[test]
    fn resolve_prefers_explicit_and_ignores_missing_default() {
        let dir = std::env::temp_dir().join(format!("blacktoad-cfg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(Config::resolve(None, &dir).unwrap().is_none());
        fs::write(
            dir.join(DEFAULT_CONFIG_FILE),
            "[python]\nsafe_functions = [\"a\"]\n",
        )
        .unwrap();
        let (path, config) = Config::resolve(None, &dir).unwrap().unwrap();
        assert!(path.ends_with(DEFAULT_CONFIG_FILE));
        assert_eq!(config.python.safe_functions, vec!["a"]);
        assert!(Config::resolve(Some(&dir.join("nope.toml")), &dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
