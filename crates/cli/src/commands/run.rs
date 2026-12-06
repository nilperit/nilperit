//! `nilperit run`: a long-running process that backs up its sources into a journal on a
//! schedule (ADR 0020).
//!
//! The process reads a configuration file (see [`crate::config`]): the one that `--config`
//! names, or else the one that `NILPERIT_CONFIG` names. It runs each source when
//! it is due: all of them at the start, and then one interval after the end of each run. It
//! runs one source at a time. A run is the same as `nilperit sync`: it takes the writer lock of
//! the journal, so no other run writes at the same time (format.md 8.6).
//!
//! A run that fails does not stop the process: the failure is logged, and the source is tried
//! again after its interval. The first `SIGINT` or `SIGTERM` (Ctrl-C) says: finish the current
//! run, and then stop. The second one stops at once. A run that is stopped at once leaves the
//! writer lock behind, and no data is lost: the lock goes stale and the next process takes it
//! over (format.md 8.6.2).
//!
//! The log is on the error output, one line for each event: a time, fixed words and numbers.
//! It never has the name of a folder, of a source or of a file: a log leaves the machine in
//! files and in mail (AGENTS.md).

use super::common::now_ms;
use super::sync::{SyncRequest, sync_folder};
use crate::cli::RunArgs;
use crate::config::{self, Config};
use crate::display::time;
use crate::environment::Environment;
use crate::error::CliError;
use crate::exec::block_on;
use crate::schedule::{Next, Schedule};
use crate::stop::Stop;
use nilperit_journal::{Progress, SyncReport};
use nilperit_reader::Store;
use nilperit_target_fs::FsTarget;
use rand_core::CryptoRng;
use std::io::Write;
use std::process::ExitCode;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// The exit code of a run of `--once` that finished and could not read some items.
const EXIT_WITH_WARNINGS: u8 = 3;
/// The exit code of a process that was stopped at once (the second signal): 128 and SIGINT.
const EXIT_STOPPED_AT_ONCE: i32 = 130;

pub fn run<R: CryptoRng>(
    args: &RunArgs,
    env: &Environment,
    err: &mut (dyn Write + Send),
    rng: &mut R,
) -> Result<ExitCode, CliError> {
    // The option is stronger than the variable.
    let path = args
        .config
        .as_ref()
        .or(env.config.as_ref())
        .ok_or(CliError::NoConfig)?;
    let config = config::load(path)?;
    // The journal must be there before the process waits for anything.
    block_on(Store::open_journal(FsTarget::new(&config.journal))).map_err(CliError::Store)?;

    let stop = signal_stop()?;

    let mut clock = RealTime::new();
    let summary = serve(&config, args.once, &stop, &mut clock, err, rng)?;
    Ok(if summary.failed_runs > 0 && args.once {
        ExitCode::FAILURE
    } else if summary.runs_with_warnings > 0 && args.once {
        ExitCode::from(EXIT_WITH_WARNINGS)
    } else {
        ExitCode::SUCCESS
    })
}

/// The stop of this process. The handler for the signals is made once for the process (the
/// system keeps one), and every call gets the same stop.
fn signal_stop() -> Result<Arc<Stop>, CliError> {
    // `get_or_init` runs the closure once, also when threads ask at the same time.
    static STOP: OnceLock<Result<Arc<Stop>, String>> = OnceLock::new();
    STOP.get_or_init(|| {
        let stop = Arc::new(Stop::new());
        let handler = Arc::clone(&stop);
        ctrlc::set_handler(move || {
            // The handler runs on a thread of its own. The log lines are direct output of the
            // process, with fixed words only.
            if handler.request() >= 2 {
                eprintln!(
                    "{} stop requested again: stopping at once",
                    log_time(now_ms())
                );
                std::process::exit(EXIT_STOPPED_AT_ONCE);
            }
            eprintln!(
                "{} stop requested: finishing the current run",
                log_time(now_ms())
            );
        })
        .map_err(|e| e.to_string())?;
        Ok(stop)
    })
    .as_ref()
    .map(Arc::clone)
    .map_err(|why| CliError::Signal(why.clone()))
}

/// The time, and a wait that a stop can end. The loop does not read the clock of the system
/// itself, so that a test can run a day in a moment.
pub trait Time {
    /// The time since the process started.
    fn since_start(&self) -> Duration;
    /// The time of the clock of the system in milliseconds since 1970, for the log.
    fn wall_ms(&self) -> i64;
    /// Waits at most this long. It returns whether a stop was asked for.
    fn wait(&mut self, stop: &Stop, time: Duration) -> bool;
}

/// The clock of the system.
struct RealTime {
    start: Instant,
}

impl RealTime {
    fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Time for RealTime {
    fn since_start(&self) -> Duration {
        self.start.elapsed()
    }

    fn wall_ms(&self) -> i64 {
        now_ms()
    }

    fn wait(&mut self, stop: &Stop, time: Duration) -> bool {
        stop.wait(time)
    }
}

/// What the loop did, for the exit code of `--once` and for the tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// The runs that finished.
    pub runs: u64,
    /// The runs that finished and could not read some items.
    pub runs_with_warnings: u64,
    /// The runs that stopped with an error.
    pub failed_runs: u64,
}

/// Runs the sources of the configuration on their schedule, until a stop is asked for, or, with
/// `once`, until each source has run once.
pub fn serve<R: CryptoRng>(
    config: &Config,
    once: bool,
    stop: &Stop,
    clock: &mut dyn Time,
    log: &mut (dyn Write + Send),
    rng: &mut R,
) -> Result<Summary, CliError> {
    let intervals: Vec<Duration> = config.sources.iter().map(|s| s.interval).collect();
    let mut schedule = Schedule::new(&intervals);
    let mut summary = Summary::default();
    let total = config.sources.len();
    line(
        log,
        clock,
        &format!(
            "started: {total} {}",
            if total == 1 { "source" } else { "sources" }
        ),
    )?;

    while !stop.requested() {
        match schedule.next(clock.since_start()) {
            Next::Run(index) => {
                let Some(source) = config.sources.get(index) else {
                    break;
                };
                let label = format!("source {} of {total}", index + 1);
                line(log, clock, &format!("{label}: started"))?;
                let request = SyncRequest {
                    journal: &config.journal,
                    folder: &source.folder,
                    name: source.name.as_deref(),
                    follow_symlinks: source.follow_symlinks,
                };
                match sync_folder(&request, rng, &mut |_: Progress| {}) {
                    Ok(report) => {
                        summary.runs += 1;
                        summary.runs_with_warnings += u64::from(!report.failed.is_empty());
                        line(log, clock, &format!("{label}: done, {}", counts(&report)))?;
                    }
                    Err(CliError::LockHeld(age, _)) => {
                        summary.failed_runs += 1;
                        line(
                            log,
                            clock,
                            &format!(
                                "{label}: the journal is in use by another run (its last sign of life was {age} s ago), trying again later"
                            ),
                        )?;
                    }
                    Err(e) => {
                        summary.failed_runs += 1;
                        line(log, clock, &format!("{label}: failed: {e}"))?;
                    }
                }
                schedule.done(index, clock.since_start());
            }
            Next::Wait(time) => {
                // With `--once` each source has run: nothing more is due for a long time.
                if once || clock.wait(stop, time) {
                    break;
                }
            }
        }
    }
    line(log, clock, "stopped")?;
    Ok(summary)
}

/// What a run did, in numbers and fixed words.
fn counts(report: &SyncReport) -> String {
    format!(
        "{} new, {} changed, {} unchanged, {} deleted, {} not read, {} {}",
        report.items_new,
        report.items_changed,
        report.items_unchanged,
        report.items_deleted,
        report.failed.len(),
        report.commits,
        if report.commits == 1 {
            "commit"
        } else {
            "commits"
        },
    )
}

/// A time for the log: UTC, to the second, as `2026-12-06 12:00:00Z`.
fn log_time(milliseconds: i64) -> String {
    let second = milliseconds.div_euclid(1000).rem_euclid(60);
    format!("{}:{second:02}Z", time(milliseconds))
}

/// Writes a line of the log: the time, and the text.
fn line(log: &mut (dyn Write + Send), clock: &dyn Time, text: &str) -> Result<(), CliError> {
    writeln!(log, "{} {text}", log_time(clock.wall_ms()))?;
    log.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SourceConfig;
    use nilperit_journal::create_journal;
    use std::cell::Cell;
    use std::fs;
    use std::path::{Path, PathBuf};

    /// A clock that the test moves. A wait moves it by the time that was asked for, and a stop
    /// is asked for when it has gone past `end`.
    struct FakeTime {
        now: Cell<Duration>,
        end: Duration,
    }

    impl FakeTime {
        fn until(end: u64) -> Self {
            Self {
                now: Cell::new(Duration::ZERO),
                end: Duration::from_secs(end),
            }
        }
    }

    impl Time for FakeTime {
        fn since_start(&self) -> Duration {
            self.now.get()
        }

        fn wall_ms(&self) -> i64 {
            1_700_000_000_000 + self.now.get().as_millis() as i64
        }

        fn wait(&mut self, stop: &Stop, time: Duration) -> bool {
            let to = self.now.get() + time;
            if to >= self.end {
                self.now.set(self.end);
                stop.request();
            } else {
                self.now.set(to);
            }
            stop.requested()
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("nilperit-run-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn rng() -> impl CryptoRng {
        rand_core::UnwrapErr(getrandom::SysRng)
    }

    /// A journal, and a folder with a file whose name must never be in the log.
    fn setup(dir: &TempDir, folders: &[&str]) -> Config {
        let journal = dir.0.join("journal");
        block_on(create_journal(&FsTarget::new(&journal), &mut rng())).unwrap();
        let mut sources = Vec::new();
        for (i, name) in folders.iter().enumerate() {
            let folder = dir.0.join(name);
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join("private-file-name.txt"), format!("data {i}")).unwrap();
            sources.push(SourceConfig {
                name: None,
                folder,
                interval: Duration::from_secs(if i == 0 { 60 } else { 120 }),
                follow_symlinks: false,
            });
        }
        Config { journal, sources }
    }

    fn serve_with(
        config: &Config,
        once: bool,
        stop: &Stop,
        clock: &mut FakeTime,
    ) -> (Summary, String) {
        let mut log = Vec::new();
        let summary = serve(config, once, stop, clock, &mut log, &mut rng()).unwrap();
        (summary, String::from_utf8(log).unwrap())
    }

    fn count(log: &str, text: &str) -> usize {
        log.lines().filter(|l| l.contains(text)).count()
    }

    #[test]
    fn each_source_runs_at_the_start_and_then_after_its_interval() {
        let dir = TempDir::new("schedule");
        let config = setup(&dir, &["secret-one", "secret-two"]);
        let stop = Stop::new();
        let (summary, log) = serve_with(&config, false, &stop, &mut FakeTime::until(300));
        // Source 1 (every 60 s) runs at 0, 60, 120, 180 and 240. Source 2 (every 120 s) runs at
        // 0, 120 and 240.
        assert_eq!(count(&log, "source 1 of 2: done"), 5, "{log}");
        assert_eq!(count(&log, "source 2 of 2: done"), 3, "{log}");
        assert_eq!(summary.runs, 8);
        assert_eq!(summary.failed_runs, 0);
        assert!(
            log.starts_with("2023-11-14 22:13:20Z started: 2 sources\n"),
            "{log}"
        );
        assert!(log.ends_with("stopped\n"), "{log}");
        // The first run stored the file. The later ones found nothing new, and wrote nothing.
        assert!(log.contains("source 1 of 2: done, 1 new, 0 changed, 0 unchanged, 0 deleted, 0 not read, 1 commit"), "{log}");
        assert!(log.contains("source 1 of 2: done, 0 new, 0 changed, 1 unchanged, 0 deleted, 0 not read, 0 commits"), "{log}");
    }

    #[test]
    fn the_log_never_has_a_name_or_a_path() {
        let dir = TempDir::new("names");
        let config = setup(&dir, &["secret-one", "secret-two"]);
        let stop = Stop::new();
        let (_, log) = serve_with(&config, false, &stop, &mut FakeTime::until(130));
        for forbidden in [
            "secret-one",
            "secret-two",
            "private-file-name",
            dir.0.to_string_lossy().as_ref(),
        ] {
            assert!(!log.contains(forbidden), "{forbidden}\n{log}");
        }
    }

    #[test]
    fn a_source_that_fails_does_not_stop_the_others() {
        let dir = TempDir::new("failing");
        let config = setup(&dir, &["secret-one", "secret-two"]);
        // The first folder is gone.
        fs::remove_dir_all(&config.sources[0].folder).unwrap();
        let stop = Stop::new();
        let (summary, log) = serve_with(&config, false, &stop, &mut FakeTime::until(130));
        assert_eq!(count(&log, "source 1 of 2: failed"), 3, "{log}");
        assert_eq!(count(&log, "source 2 of 2: done"), 2, "{log}");
        assert_eq!(summary.failed_runs, 3);
        assert_eq!(summary.runs, 2);
        // The message of a failure has the kind of the error, and no name.
        assert!(!log.contains("secret-one"), "{log}");
    }

    #[test]
    fn a_journal_in_use_is_tried_again_later() {
        use nilperit_format::{HolderId, LockFile};
        let dir = TempDir::new("busy");
        let config = setup(&dir, &["secret-one"]);
        // Another run holds the lock, and its last sign of life is now.
        let lock = LockFile {
            holder_id: HolderId::from_bytes([0xaa; 16]),
            heartbeat: now_ms(),
        };
        fs::create_dir_all(config.journal.join("locks")).unwrap();
        fs::write(config.journal.join("locks/writer"), lock.encode()).unwrap();
        let stop = Stop::new();
        let (summary, log) = serve_with(&config, false, &stop, &mut FakeTime::until(130));
        assert_eq!(
            count(&log, "the journal is in use by another run"),
            3,
            "{log}"
        );
        assert_eq!(summary.runs, 0);
        // Nothing was written, and the lock is not touched.
        assert_eq!(
            fs::read(config.journal.join("locks/writer")).unwrap(),
            lock.encode()
        );
    }

    #[test]
    fn once_runs_each_source_one_time_and_stops() {
        let dir = TempDir::new("once");
        let config = setup(&dir, &["secret-one", "secret-two"]);
        let stop = Stop::new();
        let (summary, log) = serve_with(&config, true, &stop, &mut FakeTime::until(1_000_000));
        assert_eq!(summary.runs, 2);
        assert_eq!(count(&log, "done"), 2, "{log}");
        assert!(log.ends_with("stopped\n"));
    }

    #[test]
    fn a_stop_before_the_start_runs_nothing() {
        let dir = TempDir::new("early");
        let config = setup(&dir, &["secret-one"]);
        let stop = Stop::new();
        stop.request();
        let (summary, log) = serve_with(&config, false, &stop, &mut FakeTime::until(1_000));
        assert_eq!(summary, Summary::default());
        assert_eq!(count(&log, "started:"), 1);
        assert_eq!(count(&log, "source 1"), 0, "{log}");
        // The journal has no source and no pack: nothing was written.
        let packs = config.journal.join("packs");
        assert!(!packs.exists() || fs::read_dir(packs).unwrap().next().is_none());
    }

    #[test]
    fn a_run_that_ends_a_source_with_unreadable_items_is_a_warning() {
        // An item that cannot be read is counted, and the run still counts as finished.
        let dir = TempDir::new("warning");
        let mut config = setup(&dir, &["secret-one"]);
        let folder: &Path = &config.sources[0].folder;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let hidden = folder.join("unreadable.txt");
            fs::write(&hidden, b"x").unwrap();
            fs::set_permissions(&hidden, fs::Permissions::from_mode(0o000)).unwrap();
            // A user who can read every file (root) cannot make a file unreadable.
            if fs::read(&hidden).is_ok() {
                return;
            }
        }
        config.sources.truncate(1);
        let stop = Stop::new();
        let (summary, log) = serve_with(&config, true, &stop, &mut FakeTime::until(1_000));
        #[cfg(unix)]
        {
            assert_eq!(summary.runs, 1, "{log}");
            assert_eq!(summary.runs_with_warnings, 1, "{log}");
            assert!(log.contains("1 not read"), "{log}");
        }
        #[cfg(not(unix))]
        let _ = (summary, log);
    }
}
