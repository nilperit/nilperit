//! The errors of the program. A message tells what went wrong. It never has keys or content.

use crate::config::ConfigError;
use nilperit_journal::{InitError, LockError, SyncError};
use nilperit_reader::{JournalError, StoreError};
use std::fmt;
use std::io;

/// Something that stops a command.
#[derive(Debug)]
pub enum CliError {
    /// A journal cannot be made.
    Init(InitError),
    /// The program cannot write its output.
    Output(io::ErrorKind),
    /// The name of the source is empty.
    EmptyName,
    /// The folder to back up cannot be used. Only the kind of the error is shown.
    Folder(io::ErrorKind),
    /// Another run has the writer lock. The value is the age of its last heartbeat, in
    /// seconds, and the number of seconds after which the lock is stale.
    LockHeld(u64, u64),
    /// The writer lock cannot be taken.
    Lock(LockError),
    /// The run failed.
    Sync(SyncError),
    /// The journal cannot be opened.
    Store(StoreError),
    /// The configuration file of `run` cannot be used.
    Config(ConfigError),
    /// `run` has no configuration file: no option and no variable.
    NoConfig,
    /// The program cannot ask the system for the signals that stop it.
    Signal(String),
    /// The ID of a source is not 32 hexadecimal characters.
    BadSourceId,
    /// The journal has no source with that name or ID.
    NoSuchSource,
    /// The journal of a source cannot be read. Part of the journal is damaged or missing.
    Journal(JournalError),
    /// The folder to restore into cannot be used. Only the kind of the error is shown.
    Destination(io::ErrorKind),
    /// The folder to restore into is in the journal.
    DestinationInVault,
    /// The journal has no sources, or more than one and none was named. The value is the
    /// number of sources.
    SourceNotChosen(usize),
    /// The path to restore is not a path of the source.
    BadPath,
    /// No item has that path.
    NothingMatches,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Init(e) => e.fmt(f),
            Self::EmptyName => f.write_str("the name of the source is empty"),
            Self::Folder(kind) => write!(f, "the folder to back up cannot be used ({kind:?})"),
            Self::LockHeld(age, stale) => write!(
                f,
                "another run has the writer lock of this journal (its last sign of life was {age} s ago). \
                 If no run is active, the lock can be taken over after {stale} s of silence"
            ),
            Self::Store(StoreError::NoValidConfig) => f.write_str(
                "no valid journal config: the folder is not a journal, its config is damaged, or it is a sealed vault, which these commands cannot read",
            ),
            Self::Store(e) => e.fmt(f),
            Self::Config(e) => e.fmt(f),
            Self::NoConfig => f.write_str(
                "no configuration file: name one with --config, or set NILPERIT_CONFIG",
            ),
            Self::Signal(why) => write!(f, "cannot listen for the signals that stop the program: {why}"),
            Self::BadSourceId => f.write_str("a source ID is 32 hexadecimal characters"),
            Self::NoSuchSource => f.write_str("the journal has no source with that name or ID"),
            Self::Journal(e) => write!(f, "the journal of the source cannot be read: {e}"),
            Self::Destination(kind) => write!(f, "the folder to restore into cannot be used ({kind:?})"),
            Self::DestinationInVault => f.write_str("the folder to restore into is inside the journal"),
            Self::SourceNotChosen(0) => f.write_str("the journal has no sources"),
            Self::SourceNotChosen(n) => write!(
                f,
                "the journal has {n} sources: name one with --name, or give its ID with --source-id (`nilperit ls` shows them)"
            ),
            Self::BadPath => f.write_str("a path has parts between `/`, and none is empty, `.` or `..`"),
            Self::NothingMatches => f.write_str("no item has that path"),
            Self::Lock(e) => e.fmt(f),
            Self::Sync(e) => e.fmt(f),
            Self::Output(kind) => write!(f, "cannot write the output ({kind:?})"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<InitError> for CliError {
    fn from(e: InitError) -> Self {
        Self::Init(e)
    }
}

impl From<ConfigError> for CliError {
    fn from(e: ConfigError) -> Self {
        Self::Config(e)
    }
}

impl From<SyncError> for CliError {
    fn from(e: SyncError) -> Self {
        match e {
            // The same message as `ls` and `restore` give for a folder that is not a journal.
            SyncError::Store(e) => Self::Store(e),
            other => Self::Sync(other),
        }
    }
}

impl From<io::Error> for CliError {
    fn from(e: io::Error) -> Self {
        Self::Output(e.kind())
    }
}
