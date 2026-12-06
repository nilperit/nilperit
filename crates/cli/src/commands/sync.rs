//! `nilperit sync`: back up a folder into a journal.

use super::common::now_ms;
use crate::cli::SyncArgs;
use crate::display::size;
use crate::environment::Environment;
use crate::error::CliError;
use crate::exec::block_on;
use crate::progress::{Status, with_reporter};
use nilperit_collector_fs::{FolderCollector, Symlinks};
use nilperit_journal::{
    Counts, FailedItem, LockError, Progress, SyncOptions, SyncReport, WriterLock, source_id,
    sync_with_progress,
};
use nilperit_target_fs::FsTarget;
use rand_core::CryptoRng;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

/// The time of silence after which a run can take over the writer lock of another run
/// (format.md 8.6.2). A run writes a sign of life at every commit and at every pack, so
/// a run that is working is never this quiet. It must be much longer than the pause of a
/// busy machine and the difference between two clocks (format.md 8.6.5).
const LOCK_STALE_AFTER_MS: i64 = 10 * 60 * 1000;

/// The exit code of a run that finished and could not read some items.
const EXIT_WITH_WARNINGS: u8 = 3;

pub fn run<R: CryptoRng>(
    args: &SyncArgs,
    env: &Environment,
    out: &mut dyn Write,
    err: &mut (dyn Write + Send),
    rng: &mut R,
) -> Result<ExitCode, CliError> {
    let request = SyncRequest {
        journal: &args.journal,
        folder: &args.folder,
        name: args.name.as_deref(),
        follow_symlinks: args.follow_symlinks,
    };
    let report = with_reporter(err, env.progress, |reporter| {
        sync_folder(&request, rng, &mut |progress| {
            reporter.report(status(progress));
        })
    })?;

    show(out, &report, args.verbose)?;
    Ok(if report.failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_WITH_WARNINGS)
    })
}

/// One folder into one journal: what `sync` and each run of `run` do.
pub struct SyncRequest<'a> {
    /// The folder of the journal.
    pub journal: &'a Path,
    /// The folder to back up.
    pub folder: &'a Path,
    /// The name of the source. The default is the full path of the folder.
    pub name: Option<&'a str>,
    /// Whether to follow symbolic links.
    pub follow_symlinks: bool,
}

/// Backs up a folder into a journal: it takes the writer lock, runs the engine, and frees the
/// lock whatever the result was. `progress` hears the steps. It has numbers only.
pub fn sync_folder<R: CryptoRng>(
    request: &SyncRequest<'_>,
    rng: &mut R,
    progress: &mut dyn FnMut(Progress),
) -> Result<SyncReport, CliError> {
    let target = FsTarget::new(request.journal);

    let folder = fs::canonicalize(request.folder).map_err(|e| CliError::Folder(e.kind()))?;
    if !folder.is_dir() {
        return Err(CliError::Folder(io::ErrorKind::InvalidInput));
    }
    // The journal can be inside the folder. The walk leaves it out.
    let journal = fs::canonicalize(request.journal).map_err(|e| CliError::Folder(e.kind()))?;

    // The name of a source is the full path of the folder, unless the person gave one. The
    // path is changed to text when it is not text (format.md 5.4.5.1).
    let name = request
        .name
        .map_or_else(|| folder.to_string_lossy().into_owned(), str::to_owned);
    let source = source_id(&name).ok_or(CliError::EmptyName)?;

    let mut connector =
        FolderCollector::new(&folder)
            .exclude(journal)
            .symlinks(if request.follow_symlinks {
                Symlinks::Follow
            } else {
                Symlinks::Skip
            });

    let started = now_ms();
    let lock = match block_on(WriterLock::acquire(
        &target,
        started,
        LOCK_STALE_AFTER_MS,
        rng,
    )) {
        Ok(lock) => lock,
        Err(LockError::Held { heartbeat, .. }) => {
            let seconds = |ms: i64| u64::try_from(ms.max(0) / 1000).unwrap_or(0);
            return Err(CliError::LockHeld(
                seconds(started - heartbeat),
                seconds(LOCK_STALE_AFTER_MS),
            ));
        }
        Err(e) => return Err(CliError::Lock(e)),
    };
    let result = block_on(sync_with_progress(
        &lock,
        source,
        &mut connector,
        &SyncOptions::default(),
        now_ms,
        rng,
        progress,
    ));
    // Free the lock whatever the result was. When this fails, the lock goes stale.
    let _ = block_on(lock.release());
    Ok(result?)
}

/// What the person reads of a step of the run. It has numbers only: a name never goes on
/// the line of progress (AGENTS.md).
fn status(progress: Progress) -> Status {
    let transfer = |label, counts: Counts| {
        Status::transfer(
            label,
            (counts.items_done, counts.items_total),
            counts.bytes_done,
            counts.bytes_total,
        )
    };
    match progress {
        Progress::OpeningStore => Status::step("Opening the journal"),
        Progress::ReplayingJournal => Status::step("Reading the journal"),
        Progress::ReadingSource => Status::step("Listing the folder"),
        Progress::Reading(counts) => transfer("Backing up", counts),
        Progress::Committing(counts) => transfer("Writing to the journal", counts),
    }
}

/// Shows what the run did. File names are shown only for `-v`, and only for the items that
/// could not be read: a name can say a lot about its owner (AGENTS.md).
fn show(out: &mut dyn Write, report: &SyncReport, verbose: bool) -> io::Result<()> {
    if report.commits == 0 && report.failed.is_empty() {
        let n = report.items_unchanged;
        let (noun, verb) = if n == 1 {
            ("item", "is")
        } else {
            ("items", "are")
        };
        writeln!(
            out,
            "Nothing changed: {n} {noun} {verb} in the journal already."
        )?;
        return out.flush();
    }
    writeln!(
        out,
        "Items: {} new, {} changed, {} unchanged, {} deleted.",
        report.items_new, report.items_changed, report.items_unchanged, report.items_deleted
    )?;
    if report.commits > 0 {
        writeln!(
            out,
            "Read {}, wrote {} in {} {}.",
            size(report.bytes_read),
            size(report.bytes_written),
            report.commits,
            if report.commits == 1 {
                "commit"
            } else {
                "commits"
            },
        )?;
    }
    if !report.failed.is_empty() {
        writeln!(
            out,
            "{} {} could not be read{}. They are not in this snapshot, and what the journal has of them stays.",
            report.failed.len(),
            if report.failed.len() == 1 {
                "item"
            } else {
                "items"
            },
            if verbose {
                ":"
            } else {
                " (use -v to see which)"
            },
        )?;
        if verbose {
            for failed in &report.failed {
                writeln!(
                    out,
                    "  {}: {}",
                    String::from_utf8_lossy(&failed.native_id),
                    why(failed)
                )?;
            }
        }
    }
    out.flush()
}

/// What a failure means for the person.
fn why(failed: &FailedItem) -> String {
    match failed.kind {
        io::ErrorKind::Unsupported => {
            "not a regular file (a link, a socket, a pipe or a device)".into()
        }
        io::ErrorKind::PermissionDenied => "permission denied".into(),
        io::ErrorKind::FileTooLarge => {
            "too large for the journal (above about 7.5 TiB with the default chunk size)".into()
        }
        io::ErrorKind::InvalidInput => "the same name occurs twice".into(),
        io::ErrorKind::Other => {
            "a link that cannot be followed, or a folder that cannot be listed".into()
        }
        kind => format!("{kind:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_is_too_large_has_its_own_text() {
        let failed = FailedItem {
            native_id: b"x".to_vec(),
            kind: io::ErrorKind::FileTooLarge,
        };
        assert!(why(&failed).starts_with("too large for the journal"));
    }
}
