//! What the program takes from its surroundings.
//!
//! The values are read once in `main` and passed in, so that the tests can give their own
//! and never touch the environment of the process.

use crate::progress::ProgressMode;
use std::io::IsTerminal;
use std::time::Duration;

/// The surroundings of a run.
#[derive(Clone, Debug, Default)]
pub struct Environment {
    /// How a command that takes time shows its progress, on the error output.
    pub progress: ProgressMode,
}

/// The time between two lines of progress when the error output is not a terminal.
const HEARTBEAT: Duration = Duration::from_secs(30);

impl Environment {
    /// Reads the surroundings of the process: whether the error output is a terminal, and
    /// `TERM`.
    pub fn from_process() -> Self {
        let dumb = std::env::var_os("TERM").is_some_and(|term| term == "dumb");
        Self {
            progress: progress_mode(std::io::stderr().is_terminal(), dumb),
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
