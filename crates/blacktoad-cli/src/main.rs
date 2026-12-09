use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anstream::{AutoStream, ColorChoice};
use anstyle::{AnsiColor, Style};
use blacktoad_core::{connection, discovery, rules, BlackToadError, Dialect, Result};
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
    let result = run(&cli, &mut out).and_then(|()| out.flush().map_err(BlackToadError::from));

    match result {
        Ok(()) => ExitCode::SUCCESS,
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

fn run(cli: &Cli, out: &mut dyn Write) -> Result<()> {
    match &cli.command {
        Command::Version => Ok(blacktoad_report::write_version(out)?),
        Command::Rules(RulesArgs {
            command: RulesCommand::List(args),
        }) => match args.format {
            FormatArg::Text => {
                blacktoad_report::write_banner(out)?;
                Ok(blacktoad_report::write_rules_table(out, rules::RULES)?)
            }
            FormatArg::Json => Ok(writeln!(
                out,
                "{}",
                blacktoad_report::rules_json(rules::RULES)?
            )?),
        },
        Command::Scan(args) => scan(args, out),
        Command::Audit(args) => audit(args, out),
    }
}

fn scan(args: &ScanArgs, out: &mut dyn Write) -> Result<()> {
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
    let unavailable = BlackToadError::NotImplemented {
        feature: "SQL and Python source analysis",
        milestone: "Milestone 2",
    };

    match args.format {
        FormatArg::Text => {
            blacktoad_report::write_banner(out)?;
            blacktoad_report::write_discovery(out, &found, dialect)?;
        }
        FormatArg::Json => {
            writeln!(
                out,
                "{}",
                blacktoad_report::discovery_json(&found, dialect, &unavailable.to_string())?
            )?;
        }
    }
    // Never report "no findings" when nothing was analysed.
    Err(unavailable)
}

fn audit(args: &AuditArgs, out: &mut dyn Write) -> Result<()> {
    let conn = connection::validate_connection(args.database.into(), &args.url)?;
    blacktoad_report::write_banner(out)?;
    writeln!(out, "Audit target")?;
    writeln!(out, "  Database: {}", conn.database)?;
    writeln!(out, "  Target:   {}\n", conn.redacted)?;
    Err(BlackToadError::NotImplemented {
        feature: "Live database auditing",
        milestone: "Milestone 5",
    })
}
