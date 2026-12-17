//! Shared foundation for BlackToad: domain types, errors, the rule catalogue,
//! source discovery and connection-string handling.
//!
//! This crate has no knowledge of SQL parsing or database drivers, so static
//! analysis stays independent of any database connection.

pub mod config;
pub mod connection;
pub mod dialect;
pub mod discovery;
pub mod error;
pub mod finding;
pub mod pysite;
pub mod redact;
pub mod rules;
pub mod scan;

pub use dialect::Dialect;
pub use error::{BlackToadError, ExitStatus, Result};
pub use finding::{Confidence, Finding, Severity};

/// Crate version, shared by every crate in the workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Honest description of how complete this build is. Updated at each milestone.
pub const DEVELOPMENT_STAGE: &str =
    "pre-release, Milestone 4 (SQL and Python source analysis); live database auditing is not implemented yet";
