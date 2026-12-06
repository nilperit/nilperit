//! The arguments of the program.
//!
//! Parsing is here and only here: it gives a typed command, and the commands know
//! nothing about the parser.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

/// A personal backup into a journal: plain, versioned and deduplicated history on your own
/// machine.
#[derive(Debug, Parser)]
#[command(name = "nilperit", version, arg_required_else_help = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Make a new journal. A journal is not encrypted and has no key: keep it on a machine
    /// that you control, with full-disk encryption.
    Init(InitArgs),

    /// Back up a folder into a journal. Only what is new or changed is written.
    Sync(SyncArgs),

    /// List the sources of a journal, or the items of one source.
    Ls(LsArgs),

    /// Restore the files of a source from a journal into a folder. It never overwrites a file
    /// that exists.
    Restore(RestoreArgs),

    /// Run for a long time and back up the sources of a configuration file into a journal, each
    /// one after its interval. The first Ctrl-C (or SIGTERM) finishes the current run and stops.
    /// The second one stops at once.
    Run(RunArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// The folder of the new journal. It must not hold a journal or a vault.
    pub journal: PathBuf,
}

#[derive(Debug, Args)]
pub struct SyncArgs {
    /// The folder to back up.
    pub folder: PathBuf,

    /// The folder of the journal.
    #[arg(long, value_name = "FOLDER")]
    pub journal: PathBuf,

    /// The name of the source. The journal keeps the history of a source under its name.
    /// The default is the full path of the folder, so a folder that is moved starts a new
    /// source. Give the same name after a move to keep the history.
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,

    /// Follow symbolic links: back up what a link points to, under the path of the link.
    /// By default a link is not followed and not backed up.
    #[arg(long)]
    pub follow_symlinks: bool,

    /// Show the names of the items that could not be read. By default only their number
    /// is shown, because a name can say a lot about its owner.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Args)]
pub struct LsArgs {
    /// The folder of the journal.
    #[arg(long, value_name = "FOLDER")]
    pub journal: PathBuf,

    /// List the items of the source with this name (see `sync --name`).
    #[arg(long, value_name = "NAME", conflicts_with = "source_id")]
    pub name: Option<String>,

    /// List the items of the source with this ID (32 hexadecimal characters, as the
    /// list of sources shows it).
    #[arg(long, value_name = "ID")]
    pub source_id: Option<String>,
}

#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// The folder to restore into. It is made when it does not exist. Files that exist in
    /// it are never overwritten.
    pub destination: PathBuf,

    /// The folder of the journal.
    #[arg(long, value_name = "FOLDER")]
    pub journal: PathBuf,

    /// Restore the source with this name (see `sync --name`).
    #[arg(long, value_name = "NAME", conflicts_with = "source_id")]
    pub name: Option<String>,

    /// Restore the source with this ID (see `ls`). Not needed when the journal has one
    /// source.
    #[arg(long, value_name = "ID")]
    pub source_id: Option<String>,

    /// Restore only this item, or the items below this folder. The path is written as
    /// `ls` shows it, with `/` between the parts.
    #[arg(long, value_name = "PATH")]
    pub path: Option<String>,

    /// Show the names of the items that were left alone or could not be restored.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// The configuration file (TOML): the journal, and the sources with their intervals. The
    /// default is the file that the variable NILPERIT_CONFIG names.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Run each source one time and stop, for a job that something else schedules (cron or a
    /// timer). The exit code is 0, 3 when a run could not read some items, and 1 when a run
    /// failed.
    #[arg(long)]
    pub once: bool,
}
