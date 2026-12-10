//! Finding the source files a scan will analyse. Symbolic links are never
//! followed, so a scan cannot be steered outside the requested directory.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::{BlackToadError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceKind {
    Sql,
    Python,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceKind::Sql => "sql",
            SourceKind::Python => "python",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceFile {
    pub path: PathBuf,
    pub kind: SourceKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovery {
    pub files: Vec<SourceFile>,
}

impl Discovery {
    pub fn count(&self, kind: SourceKind) -> usize {
        self.files.iter().filter(|f| f.kind == kind).count()
    }
}

const SKIPPED_DIRS: [&str; 7] = [
    ".git",
    "target",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
];

pub fn kind_for(path: &Path) -> Option<SourceKind> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    match ext.as_str() {
        "sql" => Some(SourceKind::Sql),
        "py" => Some(SourceKind::Python),
        _ => None,
    }
}

fn io_err(path: &Path, source: std::io::Error) -> BlackToadError {
    BlackToadError::Io {
        path: path.display().to_string(),
        source,
    }
}

/// Validate a single file given with `--file`.
pub fn discover_file(path: &Path) -> Result<Discovery> {
    let meta = fs::metadata(path).map_err(|e| io_err(path, e))?;
    if !meta.is_file() {
        return Err(BlackToadError::InvalidInput(format!(
            "'{}' is not a file; use --path to scan a directory",
            path.display()
        )));
    }
    let kind = kind_for(path).ok_or_else(|| {
        BlackToadError::InvalidInput(format!(
            "unsupported file type '{}'; expected a .sql or .py file",
            path.display()
        ))
    })?;
    Ok(Discovery {
        files: vec![SourceFile {
            path: path.to_path_buf(),
            kind,
        }],
    })
}

/// Recursively collect `.sql` and `.py` files under `root` (or accept a single
/// supported file). Results are sorted so output is deterministic.
pub fn discover_path(root: &Path) -> Result<Discovery> {
    let meta = fs::metadata(root).map_err(|e| io_err(root, e))?;
    if meta.is_file() {
        return discover_file(root);
    }

    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if dir == root => return Err(io_err(&dir, e)),
            Err(e) => {
                tracing::warn!("skipping unreadable directory '{}': {e}", dir.display());
                continue;
            }
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let name = entry.file_name();
                let skip = name.to_str().is_some_and(|n| SKIPPED_DIRS.contains(&n));
                if !skip {
                    pending.push(path);
                }
            } else if file_type.is_file() {
                if let Some(kind) = kind_for(&path) {
                    files.push(SourceFile { path, kind });
                }
            }
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Discovery { files })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let p = std::env::temp_dir().join(format!("blacktoad-test-{}-{n}", std::process::id()));
            fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
        fn touch(&self, rel: &str) {
            let p = self.0.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x").unwrap();
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn finds_sql_and_python_recursively_and_sorted() {
        let t = TempDir::new();
        t.touch("b.sql");
        t.touch("a.py");
        t.touch("sub/deep/C.SQL");
        t.touch("notes.txt");
        let d = discover_path(&t.0).unwrap();
        assert_eq!(d.count(SourceKind::Sql), 2);
        assert_eq!(d.count(SourceKind::Python), 1);
        let mut sorted = d.files.clone();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(d.files, sorted);
    }

    #[test]
    fn skips_vendor_and_vcs_directories() {
        let t = TempDir::new();
        t.touch("keep.sql");
        t.touch(".git/hooks/x.py");
        t.touch("node_modules/pkg/y.sql");
        t.touch("target/z.py");
        assert_eq!(discover_path(&t.0).unwrap().files.len(), 1);
    }

    #[test]
    fn single_file_validation() {
        let t = TempDir::new();
        t.touch("q.sql");
        t.touch("q.txt");
        assert_eq!(discover_file(&t.0.join("q.sql")).unwrap().files.len(), 1);
        assert!(discover_file(&t.0.join("q.txt")).is_err());
        assert!(discover_file(&t.0).is_err());
        assert!(matches!(
            discover_file(&t.0.join("missing.sql")),
            Err(BlackToadError::Io { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn does_not_follow_symlinks() {
        let t = TempDir::new();
        let outside = TempDir::new();
        outside.touch("secret.sql");
        t.touch("real.sql");
        std::os::unix::fs::symlink(&outside.0, t.0.join("link")).unwrap();
        assert_eq!(discover_path(&t.0).unwrap().files.len(), 1);
    }
}
