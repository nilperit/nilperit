//! What the program takes from its surroundings.
//!
//! The values are read once in `main` and passed in, so that the tests can give their own
//! and never touch the environment of the process.

use crate::progress::ProgressMode;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::time::Duration;

/// The surroundings of a run.
#[derive(Clone, Debug, Default)]
pub struct Environment {
    /// How a command that takes time shows its progress, on the error output.
    pub progress: ProgressMode,
    /// The configuration file that the person named in `NILPERIT_CONFIG`, for `nilperit run`.
    /// The option `--config` is stronger. An empty value is no value.
    pub config: Option<PathBuf>,
}

/// The time between two lines of progress when the error output is not a terminal.
const HEARTBEAT: Duration = Duration::from_secs(30);

impl Environment {
    /// Reads the surroundings of the process: whether the error output is a terminal, `TERM`,
    /// and `NILPERIT_CONFIG`.
    pub fn from_process() -> Self {
        let dumb = std::env::var_os("TERM").is_some_and(|term| term == "dumb");
        Self {
            progress: progress_mode(std::io::stderr().is_terminal(), dumb),
            config: std::env::var_os("NILPERIT_CONFIG")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
        }
    }
}

/// A line that is redrawn needs a terminal that does it. Otherwise a line now and then
/// shows that the run is alive.
fn progress_mode(stderr_is_terminal: bool, dumb_terminal: bool) -> ProgressMode {
    if stderr_is_terminal && !dumb_terminal {
        ProgressMode::Live
    } else {
        ProgressMode::Heartbeat(HEARTBEAT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_terminal_gets_a_live_line_and_everything_else_gets_a_heartbeat() {
        assert_eq!(progress_mode(true, false), ProgressMode::Live);
        assert_eq!(
            progress_mode(true, true),
            ProgressMode::Heartbeat(HEARTBEAT)
        );
        assert_eq!(
            progress_mode(false, false),
            ProgressMode::Heartbeat(HEARTBEAT)
        );
    }
}
