//! Bridge to the Python analysis helper.
//!
//! Python is an *optional* runtime dependency. The helper's source is embedded
//! in the executable and written to a private temporary directory when a scan
//! needs it, so a single `blacktoad.exe` is enough; only a Python 3.8+
//! interpreter has to be installed. The helper parses source text with
//! `ast.parse` and never executes it.
//!
//! Protocol: JSON Lines over the child's stdin and stdout, one request and
//! one response at a time, with a timeout on every response.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use blacktoad_core::pysite::FileAnalysis;
use serde::Deserialize;
use serde_json::json;

const INIT_PY: &str = include_str!("../../../python/blacktoad_analysis/__init__.py");
const MAIN_PY: &str = include_str!("../../../python/blacktoad_analysis/__main__.py");
const ANALYZER_PY: &str = include_str!("../../../python/blacktoad_analysis/analyzer.py");

pub const PROTOCOL_VERSION: u64 = 1;
const MIN_PYTHON: (u32, u32) = (3, 8);
const HELLO_TIMEOUT: Duration = Duration::from_secs(30);
const ANALYZE_TIMEOUT: Duration = Duration::from_secs(60);
const ENV_PYTHON: &str = "BLACKTOAD_PYTHON";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnalyzeError {
    /// No usable Python 3.8+ interpreter (or the helper could not start).
    Unavailable(String),
    /// The file is not valid Python for the interpreter in use.
    Syntax {
        line: u32,
        column: u32,
        message: String,
    },
    /// This file could not be analysed; later files may still work.
    Failed(String),
}

impl std::fmt::Display for AnalyzeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AnalyzeError::Unavailable(r) | AnalyzeError::Failed(r) => f.write_str(r),
            AnalyzeError::Syntax {
                line,
                column,
                message,
            } => {
                write!(
                    f,
                    "Python syntax error at line {line}, column {column}: {message}"
                )
            }
        }
    }
}

/// A located interpreter: program, leading arguments (for `py -3`), version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PythonRuntime {
    program: String,
    base_args: Vec<String>,
    pub version: (u32, u32, u32),
}

pub fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let mut it = text.trim().split('.').map(|p| p.trim().parse::<u32>());
    Some((
        it.next()?.ok()?,
        it.next()?.ok()?,
        it.next().and_then(|r| r.ok()).unwrap_or(0),
    ))
}

fn probe(program: &str, base_args: &[String]) -> Option<PythonRuntime> {
    let out = Command::new(program)
        .args(base_args)
        .args(["-c", "import sys;print('%d.%d.%d' % sys.version_info[:3])"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let version = parse_version(&String::from_utf8_lossy(&out.stdout))?;
    Some(PythonRuntime {
        program: program.to_string(),
        base_args: base_args.to_vec(),
        version,
    })
}

fn candidates() -> Vec<(&'static str, Vec<String>)> {
    if cfg!(windows) {
        vec![
            ("py", vec!["-3".to_string()]),
            ("python", vec![]),
            ("python3", vec![]),
        ]
    } else {
        vec![("python3", vec![]), ("python", vec![])]
    }
}

/// Find a Python 3.8+ interpreter: the explicit path (flag or
/// `BLACKTOAD_PYTHON`) if given, otherwise the usual names on `PATH`.
pub fn discover(explicit: Option<&Path>) -> Result<PythonRuntime, String> {
    let from_env = std::env::var_os(ENV_PYTHON).map(PathBuf::from);
    let explicit = explicit.map(Path::to_path_buf).or(from_env);

    let found = match &explicit {
        Some(path) => {
            let p = path.to_string_lossy().to_string();
            probe(&p, &[]).ok_or_else(|| {
                format!("the Python interpreter '{p}' could not be run (check --python or {ENV_PYTHON})")
            })?
        }
        None => candidates()
            .into_iter()
            .find_map(|(prog, args)| probe(prog, &args))
            .ok_or_else(|| {
                "Python 3.8 or newer was not found; install Python or point to it with \
                 --python or the BLACKTOAD_PYTHON environment variable"
                    .to_string()
            })?,
    };
    if (found.version.0, found.version.1) < MIN_PYTHON {
        return Err(format!(
            "Python {}.{}.{} is too old; Python {}.{} or newer is required",
            found.version.0, found.version.1, found.version.2, MIN_PYTHON.0, MIN_PYTHON.1
        ));
    }
    Ok(found)
}

/// A private temporary directory holding the embedded helper, removed on drop.
struct HelperDir(PathBuf);

impl HelperDir {
    /// Creates a directory nobody else is using. The name carries a counter
    /// as well as the process ID and a timestamp, and the directory is created
    /// with `create_dir`, which fails if it already exists, so two helpers (for
    /// example in parallel tests) can never share, or delete, each other's files.
    fn create() -> std::io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        fs::create_dir_all(&base)?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut last_error = None;
        for _ in 0..16 {
            let seq = NEXT.fetch_add(1, Ordering::SeqCst);
            let root = base.join(format!("blacktoad-py-{}-{nanos}-{seq}", std::process::id()));
            match fs::create_dir(&root) {
                Ok(()) => {
                    let dir = HelperDir(root);
                    let pkg = dir.0.join("blacktoad_analysis");
                    fs::create_dir(&pkg)?;
                    fs::write(pkg.join("__init__.py"), INIT_PY)?;
                    fs::write(pkg.join("__main__.py"), MAIN_PY)?;
                    fs::write(pkg.join("analyzer.py"), ANALYZER_PY)?;
                    return Ok(dir);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_error = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_error.unwrap_or_else(|| std::io::Error::other("cannot create a helper directory")))
    }
}

impl Drop for HelperDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Deserialize)]
struct Response {
    ok: bool,
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    hello: Option<String>,
    #[serde(default)]
    protocol: Option<u64>,
    #[serde(default)]
    sites: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<ErrorBody>,
}

#[derive(Deserialize)]
struct ErrorBody {
    kind: String,
    message: String,
    #[serde(default)]
    line: Option<u32>,
    #[serde(default)]
    column: Option<u32>,
}

struct Session {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<std::io::Result<String>>,
    next_id: u64,
    _dir: HelperDir,
}

impl Session {
    fn start(rt: &PythonRuntime) -> Result<Session, String> {
        let dir =
            HelperDir::create().map_err(|e| format!("cannot create helper directory: {e}"))?;
        let mut child = Command::new(&rt.program)
            .args(&rt.base_args)
            .args(["-B", "-s", "-m", "blacktoad_analysis"])
            .current_dir(&dir.0)
            .env_remove("PYTHONPATH")
            .env_remove("PYTHONHOME")
            .env("PYTHONUTF8", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start Python: {e}"))?;
        let stdin = child.stdin.take().ok_or("cannot open the helper's stdin")?;
        let stdout = child
            .stdout
            .take()
            .ok_or("cannot open the helper's stdout")?;

        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });

        let mut session = Session {
            child,
            stdin,
            lines: rx,
            next_id: 1,
            _dir: dir,
        };
        let reply = session
            .exchange(
                &json!({"v": PROTOCOL_VERSION, "cmd": "hello"}),
                HELLO_TIMEOUT,
            )
            .map_err(|e| format!("the Python helper did not start: {e}"))?;
        if reply.hello.as_deref() != Some("blacktoad_analysis")
            || reply.protocol != Some(PROTOCOL_VERSION)
        {
            return Err("the Python helper speaks a different protocol version".into());
        }
        Ok(session)
    }

    fn exchange(
        &mut self,
        request: &serde_json::Value,
        timeout: Duration,
    ) -> Result<Response, String> {
        let line = serde_json::to_string(request).map_err(|e| e.to_string())?;
        writeln!(self.stdin, "{line}")
            .and_then(|()| self.stdin.flush())
            .map_err(|e| format!("cannot write to the helper: {e}"))?;
        match self.lines.recv_timeout(timeout) {
            Ok(Ok(text)) => serde_json::from_str(&text)
                .map_err(|e| format!("the helper sent an unreadable response: {e}")),
            Ok(Err(e)) => Err(format!("cannot read from the helper: {e}")),
            Err(RecvTimeoutError::Timeout) => Err(format!(
                "the helper did not answer within {} seconds",
                timeout.as_secs()
            )),
            Err(RecvTimeoutError::Disconnected) => Err("the helper stopped unexpectedly".into()),
        }
    }

    fn analyze(
        &mut self,
        path: &str,
        source: &str,
        safe_functions: &[String],
    ) -> Result<FileAnalysis, AnalyzeError> {
        let id = self.next_id;
        self.next_id += 1;
        let request = json!({
            "v": PROTOCOL_VERSION, "cmd": "analyze", "id": id, "path": path,
            "source": source, "safe_functions": safe_functions,
        });
        let reply = self
            .exchange(&request, ANALYZE_TIMEOUT)
            .map_err(AnalyzeError::Failed)?;
        if reply.id != Some(id) {
            return Err(AnalyzeError::Failed(
                "the helper answered a different request".into(),
            ));
        }
        if reply.ok {
            let sites = reply.sites.unwrap_or_else(|| json!([]));
            return serde_json::from_value(json!({ "sites": sites }))
                .map_err(|e| AnalyzeError::Failed(format!("unexpected helper output: {e}")));
        }
        match reply.error {
            Some(e) if e.kind == "syntax_error" => Err(AnalyzeError::Syntax {
                line: e.line.unwrap_or(1),
                column: e.column.unwrap_or(1),
                message: e.message,
            }),
            Some(e) => Err(AnalyzeError::Failed(format!("{}: {}", e.kind, e.message))),
            None => Err(AnalyzeError::Failed(
                "the helper reported an unknown error".into(),
            )),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = writeln!(
            self.stdin,
            "{}",
            json!({"v": PROTOCOL_VERSION, "cmd": "shutdown"})
        );
        let _ = self.stdin.flush();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

enum State {
    NotStarted,
    Running(Box<Session>),
    Unavailable(String),
}

/// Lazily starts the helper on the first Python file and reuses it for the
/// rest of the scan. An unusable interpreter is remembered, so it is only
/// probed once.
pub struct PythonAnalyzer {
    explicit: Option<PathBuf>,
    safe_functions: Vec<String>,
    state: State,
}

impl PythonAnalyzer {
    pub fn new(explicit: Option<PathBuf>) -> Self {
        PythonAnalyzer {
            explicit,
            safe_functions: Vec::new(),
            state: State::NotStarted,
        }
    }

    /// Functions whose results the user has declared safe to interpolate.
    pub fn with_safe_functions(mut self, names: Vec<String>) -> Self {
        self.safe_functions = names;
        self
    }

    pub fn analyze(&mut self, path: &str, source: &str) -> Result<FileAnalysis, AnalyzeError> {
        if let State::NotStarted = self.state {
            self.state = match discover(self.explicit.as_deref()).and_then(|rt| {
                tracing::info!(
                    "using Python {}.{}.{}",
                    rt.version.0,
                    rt.version.1,
                    rt.version.2
                );
                Session::start(&rt)
            }) {
                Ok(s) => State::Running(Box::new(s)),
                Err(reason) => State::Unavailable(reason),
            };
        }
        match &mut self.state {
            State::Unavailable(reason) => Err(AnalyzeError::Unavailable(reason.clone())),
            State::Running(session) => {
                let result = session.analyze(path, source, &self.safe_functions);
                if let Err(AnalyzeError::Failed(_)) = &result {
                    // The helper may be wedged: drop it and start fresh next time.
                    self.state = State::NotStarted;
                }
                result
            }
            State::NotStarted => Err(AnalyzeError::Unavailable(
                "Python helper did not start".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> Option<PythonRuntime> {
        discover(None).ok()
    }

    #[test]
    fn parses_python_version_strings() {
        assert_eq!(parse_version("3.12.3\n"), Some((3, 12, 3)));
        assert_eq!(parse_version("3.8"), Some((3, 8, 0)));
        assert_eq!(parse_version("nonsense"), None);
        assert_eq!(parse_version(""), None);
    }

    #[test]
    fn explicit_missing_interpreter_is_a_clear_error() {
        let err = discover(Some(Path::new("definitely-not-python-xyz"))).unwrap_err();
        assert!(err.contains("could not be run"), "{err}");
    }

    #[test]
    fn unavailable_python_is_reported_once_and_remembered() {
        let mut a = PythonAnalyzer::new(Some(PathBuf::from("definitely-not-python-xyz")));
        let first = a.analyze("a.py", "x = 1").unwrap_err();
        let second = a.analyze("b.py", "x = 1").unwrap_err();
        assert!(matches!(first, AnalyzeError::Unavailable(_)));
        assert_eq!(first, second);
    }

    #[test]
    fn analyses_source_end_to_end_when_python_is_installed() {
        if runtime().is_none() {
            eprintln!("skipped: no Python 3.8+ on this machine");
            return;
        }
        let mut a = PythonAnalyzer::new(None);
        let src = "def f(cur, n):\n    cur.execute(f\"SELECT * FROM t WHERE a = '{n}'\")\n";
        let r = a.analyze("a.py", src).unwrap();
        assert_eq!(r.sites.len(), 1);
        assert_eq!(r.sites[0].line, 2);
        // The same session handles further files, and syntax errors are structured.
        let err = a.analyze("b.py", "def f(:\n").unwrap_err();
        assert!(
            matches!(err, AnalyzeError::Syntax { line: 1, .. }),
            "{err:?}"
        );
        assert!(a.analyze("c.py", "x = 1\n").unwrap().sites.is_empty());
    }

    #[test]
    fn many_helper_directories_created_at_once_never_collide() {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                thread::spawn(|| {
                    (0..16)
                        .map(|_| HelperDir::create().unwrap())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let dirs: Vec<HelperDir> = handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        let mut paths: Vec<_> = dirs.iter().map(|d| d.0.clone()).collect();
        paths.sort();
        paths.dedup();
        assert_eq!(paths.len(), 128, "two helpers shared a directory");
        for d in &dirs {
            assert!(d.0.join("blacktoad_analysis").join("analyzer.py").is_file());
        }
    }

    #[test]
    fn dropping_one_helper_directory_does_not_affect_another() {
        let a = HelperDir::create().unwrap();
        let b = HelperDir::create().unwrap();
        let b_file = b.0.join("blacktoad_analysis").join("analyzer.py");
        drop(a);
        assert!(b_file.is_file());
    }

    #[test]
    fn helper_directory_is_removed_on_drop() {
        let dir = HelperDir::create().unwrap();
        let path = dir.0.clone();
        assert!(path
            .join("blacktoad_analysis")
            .join("analyzer.py")
            .is_file());
        drop(dir);
        assert!(!path.exists());
    }
}
