use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anstream::{AutoStream, ColorChoice};
use anstyle::{AnsiColor, Style};
use blacktoad_core::config::Config;
use blacktoad_core::discovery::{SourceFile, SourceKind};
use blacktoad_core::scan::{read_source_text, scan_status, FileOutcome, FileScan};
use blacktoad_core::{
    connection, discovery, rules, BlackToadError, Dialect, ExitStatus, Result, Severity,
};
use blacktoad_python::{AnalyzeError, PythonAnalyzer};
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(
    name = "blacktoad",
    version,
    about = "BlackToad: SQL injection and query security auditor. Inspect. Analyse. Secure.",
    propagate_version = true
)]
struct Cli {
    /// When to use colour in terminal output
    #[arg(long, value_enum, global = true, default_value_t = ColorArg::Auto)]
    color: ColorArg,

    /// Increase log detail on stderr (-v, -vv)
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Statically scan SQL files and Python source for risky query construction
    Scan(ScanArgs),
    /// Read-only audit of a live database's security configuration
    Audit(AuditArgs),
    /// Inspect the security rule catalogue
    Rules(RulesArgs),
    /// Show version and build information
    Version,
}

#[derive(Args, Debug)]
struct ScanArgs {
    /// A single .sql or .py file to scan
    #[arg(long, conflicts_with = "path", required_unless_present = "path")]
    file: Option<PathBuf>,

    /// A directory (or file) to scan recursively
    #[arg(long)]
    path: Option<PathBuf>,

    /// SQL dialect to assume
    #[arg(long, value_enum)]
    dialect: Option<DialectArg>,

    /// Output format
    #[arg(long, value_enum, default_value_t = FormatArg::Text)]
    format: FormatArg,

    /// Configuration file (default: blacktoad.toml in the current directory, if present)
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Python 3.8+ interpreter used to analyse .py files (default: found on PATH;
    /// also settable with BLACKTOAD_PYTHON)
    #[arg(long, value_name = "PATH")]
    python: Option<PathBuf>,

    /// Exit with code 1 when a finding at or above this severity is reported
    #[arg(long, value_enum, default_value_t = SeverityArg::Low)]
    fail_on: SeverityArg,
}

#[derive(Args, Debug)]
struct AuditArgs {
    /// Database engine
    #[arg(long, value_enum)]
    database: DialectArg,

    /// Connection URL, or a file path for SQLite. Prefer the environment
    /// variable so secrets stay out of shell history. Use a read-only account.
    #[arg(long, env = "BLACKTOAD_DATABASE_URL", hide_env_values = true)]
    url: String,

    /// Output format
    #[arg(long, value_enum, default_value_t = FormatArg::Text)]
    format: FormatArg,

    /// Exit with code 1 when a finding at or above this severity is reported
    #[arg(long, value_enum, default_value_t = SeverityArg::Low)]
    fail_on: SeverityArg,

    /// Do not verify the server's TLS certificate or host name (not recommended)
    #[arg(long)]
    accept_invalid_certs: bool,

    /// Connect without TLS if the server does not offer it (reported as a finding)
    #[arg(long)]
    allow_plaintext: bool,
}

#[derive(Args, Debug)]
struct RulesArgs {
    #[command(subcommand)]
    command: RulesCommand,
}

#[derive(Subcommand, Debug)]
enum RulesCommand {
    /// List every rule with its severity and implementation status
    List(RulesListArgs),
}

#[derive(Args, Debug)]
struct RulesListArgs {
    #[arg(long, value_enum, default_value_t = FormatArg::Text)]
    format: FormatArg,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ColorArg {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FormatArg {
    Text,
    Json,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DialectArg {
    Postgres,
    Mysql,
    Sqlite,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(s: SeverityArg) -> Self {
        match s {
            SeverityArg::Info => Severity::Info,
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

impl From<DialectArg> for Dialect {
    fn from(d: DialectArg) -> Self {
        match d {
            DialectArg::Postgres => Dialect::Postgres,
            DialectArg::Mysql => Dialect::MySql,
            DialectArg::Sqlite => Dialect::Sqlite,
        }
    }
}

impl From<ColorArg> for ColorChoice {
    fn from(c: ColorArg) -> Self {
        match c {
            ColorArg::Auto => ColorChoice::Auto,
            ColorArg::Always => ColorChoice::Always,
            ColorArg::Never => ColorChoice::Never,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(cli.verbose);

    let choice: ColorChoice = cli.color.into();
    let mut out = AutoStream::new(io::stdout(), choice);
    let result = run(&cli, &mut out).and_then(|status| {
        out.flush()?;
        Ok(status)
    });

    match result {
        Ok(status) => ExitCode::from(status.code()),
        // `blacktoad ... | head` closing the pipe early is not an error.
        Err(BlackToadError::Output(e)) if e.kind() == io::ErrorKind::BrokenPipe => {
            ExitCode::SUCCESS
        }
        Err(e) => {
            report_error(&e, choice);
            ExitCode::from(e.exit_status().code())
        }
    }
}

fn init_logging(verbose: u8) {
    let level = match verbose {
        0 => tracing::Level::WARN,
        1 => tracing::Level::INFO,
        _ => tracing::Level::DEBUG,
    };
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(io::stderr)
        .with_ansi(false)
        .without_time()
        .init();
}

fn report_error(e: &BlackToadError, choice: ColorChoice) {
    let mut err = AutoStream::new(io::stderr(), choice);
    let red = Style::new().bold().fg_color(Some(AnsiColor::Red.into()));
    let _ = writeln!(err, "{red}error{red:#}: {e}");
    if matches!(e, BlackToadError::NotImplemented { .. }) {
        let _ = writeln!(err, "note: {}", blacktoad_core::DEVELOPMENT_STAGE);
    }
}

fn run(cli: &Cli, out: &mut dyn Write) -> Result<ExitStatus> {
    match &cli.command {
        Command::Version => blacktoad_report::write_version(out)?,
        Command::Rules(RulesArgs {
            command: RulesCommand::List(args),
        }) => match args.format {
            FormatArg::Text => {
                blacktoad_report::write_banner(out)?;
                blacktoad_report::write_rules_table(out, rules::RULES)?;
            }
            FormatArg::Json => writeln!(out, "{}", blacktoad_report::rules_json(rules::RULES)?)?,
        },
        Command::Scan(args) => return scan(args, out),
        Command::Audit(args) => return audit(args, out),
    }
    Ok(ExitStatus::Success)
}

fn scan(args: &ScanArgs, out: &mut dyn Write) -> Result<ExitStatus> {
    let found = match (&args.file, &args.path) {
        (Some(file), None) => discovery::discover_file(file)?,
        (None, Some(path)) => discovery::discover_path(path)?,
        _ => {
            return Err(BlackToadError::InvalidInput(
                "specify exactly one of --file or --path".into(),
            ))
        }
    };
    let dialect: Option<Dialect> = args.dialect.map(Into::into);
    let fail_on: Severity = args.fail_on.into();
    let resolved = Config::resolve(args.config.as_deref(), std::path::Path::new("."))?;
    let config_source = resolved.as_ref().map(|(p, _)| p.display().to_string());
    let config = resolved.map(|(_, c)| c).unwrap_or_default();
    let mut python = PythonAnalyzer::new(args.python.clone())
        .with_safe_functions(config.python.safe_functions.clone());
    let scans: Vec<FileScan> = found
        .files
        .iter()
        .map(|f| scan_file(f, dialect, &mut python))
        .collect();
    let status = scan_status(&scans, fail_on);

    match args.format {
        FormatArg::Text => {
            blacktoad_report::write_banner(out)?;
            blacktoad_report::write_discovery(out, &found, dialect)?;
            blacktoad_report::write_config(out, config_source.as_deref(), &config)?;
            blacktoad_report::write_scan_results(out, &scans)?;
            blacktoad_report::write_findings(out, &scans)?;
            blacktoad_report::write_status(out, status, fail_on)?;
        }
        FormatArg::Json => {
            let used = config_source.as_deref().map(|path| (path, &config));
            writeln!(
                out,
                "{}",
                blacktoad_report::scan_json(&scans, dialect, status, fail_on, used)?
            )?;
        }
    }
    Ok(status.exit_status())
}

fn scan_file(file: &SourceFile, dialect: Option<Dialect>, python: &mut PythonAnalyzer) -> FileScan {
    let path = file.path.display().to_string();
    let source = match read_source_text(&file.path) {
        Ok(text) => text,
        Err(reason) => {
            let outcome = FileOutcome::Skipped { reason };
            return FileScan {
                path,
                kind: file.kind,
                outcome,
                findings: Vec::new(),
            };
        }
    };
    let (outcome, findings) = match file.kind {
        SourceKind::Sql => {
            let parsed = blacktoad_parser::parse_with(&source, dialect);
            let findings = blacktoad_rules::analyse_sql(&path, &source, &parsed);
            (FileOutcome::Parsed(parsed.summary()), findings)
        }
        SourceKind::Python => match python.analyze(&path, &source) {
            Ok(analysis) => {
                let found = blacktoad_rules::analyse_python(&path, &source, &analysis, dialect);
                let outcome = FileOutcome::PythonAnalysed {
                    execution_sites: found.execution_sites,
                    unparsed_sql: found.unparsed_sql,
                };
                (outcome, found.findings)
            }
            Err(AnalyzeError::Unavailable(reason)) => {
                (FileOutcome::NotAnalysed { reason }, Vec::new())
            }
            Err(other) => (
                FileOutcome::Skipped {
                    reason: other.to_string(),
                },
                Vec::new(),
            ),
        },
    };
    FileScan {
        path,
        kind: file.kind,
        outcome,
        findings,
    }
}

fn audit(args: &AuditArgs, out: &mut dyn Write) -> Result<ExitStatus> {
    let database: Dialect = args.database.into();
    // Validates the URL shape and (for SQLite) that the file exists, without
    // connecting. Errors from here on never contain the raw URL.
    connection::validate_connection(database, &args.url)?;
    let options = blacktoad_connectors::AuditOptions {
        accept_invalid_certs: args.accept_invalid_certs,
        allow_plaintext: args.allow_plaintext,
    };
    let report = blacktoad_connectors::audit(database, args.url.trim(), &options)
        .map_err(BlackToadError::Connection)?;
    let fail_on: Severity = args.fail_on.into();
    let status = report.status(fail_on);

    match args.format {
        FormatArg::Text => {
            blacktoad_report::write_banner(out)?;
            blacktoad_report::write_audit(out, &report)?;
            blacktoad_report::write_status(out, status, fail_on)?;
        }
        FormatArg::Json => {
            writeln!(
                out,
                "{}",
                blacktoad_report::audit_json(&report, status, fail_on)?
            )?;
        }
    }
    Ok(status.exit_status())
}
