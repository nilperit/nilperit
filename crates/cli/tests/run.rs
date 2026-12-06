//! `nilperit run`, as a program.

mod common;

use common::{TempDir, block_on, env, init, nilperit, write};
use nilperit_reader::Store;
use nilperit_target_fs::FsTarget;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

/// A configuration file with one source.
fn config(dir: &TempDir, journal: &Path, folder: &Path, extra: &str) -> std::path::PathBuf {
    let file = dir.0.join("nilperit.toml");
    let text = format!(
        "journal = {journal:?}\n{extra}\n[[source]]\nfolder = {folder:?}\ninterval = \"10s\"\n"
    );
    fs::write(&file, text).unwrap();
    file
}

fn sources(journal: &Path) -> usize {
    let store = block_on(Store::open_journal(FsTarget::new(journal))).unwrap();
    block_on(store.read_snapshots()).unwrap().sources().len()
}

#[test]
fn once_backs_up_each_source_and_stops() {
    let dir = TempDir::new("run-once");
    let made = init(&dir, "journal");
    let folder = dir.0.join("data");
    write(&folder, "private-file-name.txt", b"data");
    let file = config(&dir, &made.journal, &folder, "");

    let outcome = nilperit(
        &["run", "--config", file.to_str().unwrap(), "--once"],
        &env(&dir),
    );
    assert!(outcome.succeeded(), "{}", outcome.err);
    assert_eq!(sources(&made.journal), 1);
    // The log is on the error output, with times and fixed words, and with no name.
    assert!(outcome.err.contains("started: 1 source"), "{}", outcome.err);
    assert!(
        outcome.err.contains("source 1 of 1: done, 1 new"),
        "{}",
        outcome.err
    );
    assert!(
        outcome.err.trim_end().ends_with("stopped"),
        "{}",
        outcome.err
    );
    assert!(
        !outcome.err.contains("private-file-name"),
        "{}",
        outcome.err
    );
    assert!(
        !outcome.err.contains(dir.0.to_str().unwrap()),
        "{}",
        outcome.err
    );
    assert_eq!(outcome.out, "");
    // The lock is free after the run.
    assert!(!made.journal.join("locks/writer").exists());
}

#[test]
fn once_with_a_source_that_fails_exits_with_one() {
    let dir = TempDir::new("run-once-fail");
    let made = init(&dir, "journal");
    let file = config(&dir, &made.journal, &dir.0.join("not-there"), "");
    let outcome = nilperit(
        &["run", "--config", file.to_str().unwrap(), "--once"],
        &env(&dir),
    );
    assert!(outcome.failed(), "{}", outcome.err);
    assert!(
        outcome.err.contains("source 1 of 1: failed"),
        "{}",
        outcome.err
    );
}

#[test]
fn a_configuration_that_is_not_valid_stops_the_program_before_any_run() {
    let dir = TempDir::new("run-config");
    let made = init(&dir, "journal");
    let folder = dir.0.join("data");
    write(&folder, "f", b"f");

    // An unknown key, a relative path, and a missing file: an error with exit code 1, and no
    // line of the log.
    let unknown = config(&dir, &made.journal, &folder, "colour = 1");
    let outcome = nilperit(
        &["run", "--config", unknown.to_str().unwrap(), "--once"],
        &env(&dir),
    );
    assert!(outcome.failed());
    assert!(outcome.err.starts_with("error: "), "{}", outcome.err);
    assert!(!outcome.err.contains("started"), "{}", outcome.err);
    assert_eq!(sources(&made.journal), 0);

    let missing = nilperit(
        &["run", "--config", dir.0.join("nothing").to_str().unwrap()],
        &env(&dir),
    );
    assert!(missing.failed());

    // The journal must exist.
    let file = config(&dir, &dir.0.join("no-journal"), &folder, "");
    let outcome = nilperit(
        &["run", "--config", file.to_str().unwrap(), "--once"],
        &env(&dir),
    );
    assert!(outcome.failed());
    assert!(
        outcome.err.contains("no valid journal config"),
        "{}",
        outcome.err
    );

    // `--config` is required.
    assert_eq!(nilperit(&["run"], &env(&dir)).code, ExitCode::from(2));
}

/// A process that runs for a long time, and that the system tells to stop.
#[cfg(unix)]
#[test]
fn the_first_signal_finishes_the_run_and_stops_and_frees_the_lock() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let dir = TempDir::new("run-signal");
    let made = init(&dir, "journal");
    let folder = dir.0.join("data");
    write(&folder, "f", b"data");
    let file = config(&dir, &made.journal, &folder, "");

    let mut child = Command::new(env!("CARGO_BIN_EXE_nilperit"))
        .args(["run", "--config"])
        .arg(&file)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    // Wait for the first run to be done. The next one is 10 seconds away.
    let mut log = Vec::new();
    loop {
        let line = lines.next().expect("the process ended too early").unwrap();
        log.push(line.clone());
        if line.contains("source 1 of 1: done") {
            break;
        }
    }
    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    // The process stops by itself, with the code 0.
    let status = child.wait().unwrap();
    log.extend(lines.map(|l| l.unwrap()));
    assert!(status.success(), "{status:?}\n{log:?}");
    let log = log.join("\n");
    assert!(
        log.contains("stop requested: finishing the current run"),
        "{log}"
    );
    assert!(log.trim_end().ends_with("stopped"), "{log}");
    // The data is in the journal, and the lock is free.
    assert_eq!(sources(&made.journal), 1);
    assert!(!made.journal.join("locks/writer").exists());
}
