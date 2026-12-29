use thiserror::Error;

/// Process exit statuses. Stable so scripts and CI can rely on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    /// Completed without a problem.
    Success,
    /// Analysis completed and reported findings at or above the threshold.
    FindingsReported,
    /// Invalid input, unreadable files or another runtime failure.
    Failure,
    /// The requested capability is not implemented in this build.
    NotImplemented,
    /// No qualifying findings, but some input was not fully analysed (parse
    /// errors, skipped or not-yet-supported files). Never a clean result.
    Incomplete,
}

impl ExitStatus {
    pub fn code(self) -> u8 {
        match self {
            ExitStatus::Success => 0,
            ExitStatus::FindingsReported => 1,
            ExitStatus::Failure => 2,
            ExitStatus::NotImplemented => 3,
            ExitStatus::Incomplete => 4,
        }
    }
}

#[derive(Debug, Error)]
pub enum BlackToadError {
    #[error("{0}")]
    InvalidInput(String),

    #[error("cannot read '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },

    #[error("{feature} is not implemented yet (planned for {milestone})")]
    NotImplemented {
        feature: &'static str,
        milestone: &'static str,
    },

    /// A database connection or audit failure. The message never contains
    /// secrets: callers scrub it before building this error.
    #[error("{0}")]
    Connection(String),

    #[error("failed to write output: {0}")]
    Output(#[from] std::io::Error),

    #[error("failed to serialise output: {0}")]
    Serialization(#[from] serde_json::Error),
}

impl BlackToadError {
    pub fn exit_status(&self) -> ExitStatus {
        match self {
            BlackToadError::NotImplemented { .. } => ExitStatus::NotImplemented,
            _ => ExitStatus::Failure,
        }
    }
}

pub type Result<T> = std::result::Result<T, BlackToadError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_stable() {
        assert_eq!(ExitStatus::Success.code(), 0);
        assert_eq!(ExitStatus::FindingsReported.code(), 1);
        assert_eq!(ExitStatus::Failure.code(), 2);
        assert_eq!(ExitStatus::NotImplemented.code(), 3);
        assert_eq!(ExitStatus::Incomplete.code(), 4);
    }

    #[test]
    fn not_implemented_maps_to_its_own_status() {
        let e = BlackToadError::NotImplemented {
            feature: "x",
            milestone: "M2",
        };
        assert_eq!(e.exit_status(), ExitStatus::NotImplemented);
        assert_eq!(
            BlackToadError::InvalidInput("bad".into()).exit_status(),
            ExitStatus::Failure
        );
    }
}
