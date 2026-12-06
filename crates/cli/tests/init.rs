//! `nilperit init`, run in the process and as a program.

mod common;

use common::{Outcome, TempDir, block_on, env, journal_id, nilperit};
use nilperit_cli::Environment;
use nilperit_format::CipherSuite;
use nilperit_reader::Store;
use nilperit_target_fs::FsTarget;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn success(outcome: &Outcome) -> bool {
    outcome.code == ExitCode::SUCCESS
}

fn failure(outcome: &Outcome) -> bool {
    outcome.code == ExitCode::FAILURE
}

fn all_files(path: &Path, files: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                all_files(&entry.path(), files);
            } else {
                files.push(entry.path());
            }
        }
    }
}

#[test]
fn init_makes_a_journal_that_opens_with_no_key() {
    let dir = TempDir::new("init");
    let journal = dir.0.join("journal");
    let outcome = nilperit(&["init", journal.to_str().unwrap()], &env(&dir));
    assert!(success(&outcome), "{}", outcome.err);
    assert_eq!(outcome.err, "");

    // No key opens it, and it names no key: the cipher suite is `none`.
    let opened = block_on(Store::open_journal(FsTarget::new(&journal))).unwrap();
    assert_eq!(
        opened.config().essentials.store_id.to_string(),
        journal_id(&outcome.out)
    );
    assert_eq!(opened.config().essentials.cipher_suite, CipherSuite::None);
    assert_eq!(opened.config().essentials.read_public_key, None);
    // The person is told that the journal is not encrypted.
    assert!(outcome.out.contains("not encrypted"), "{}", outcome.out);
}

#[test]
fn init_shows_no_phrase_and_writes_no_credential() {
    let dir = TempDir::new("nothing");
    let journal = dir.0.join("journal");
    let outcome = nilperit(&["init", journal.to_str().unwrap()], &env(&dir));
    assert!(success(&outcome));
    // Only the journal is made: the config, and the folders for the packs and the headers.
    let mut files = Vec::new();
    all_files(&dir.0, &mut files);
    assert!(!files.is_empty());
    for file in &files {
        assert!(file.starts_with(&journal), "{file:?}");
    }
    assert!(
        !outcome.out.to_lowercase().contains("phrase"),
        "{}",
        outcome.out
    );
    assert!(!outcome.out.to_lowercase().contains("credential"));
}

#[test]
fn init_never_goes_over_a_journal() {
    let dir = TempDir::new("checks");
    let journal = dir.0.join("journal");
    assert!(success(&nilperit(
        &["init", journal.to_str().unwrap()],
        &env(&dir)
    )));
    let before = fs::read(journal.join("config-a")).unwrap();

    let again = nilperit(&["init", journal.to_str().unwrap()], &env(&dir));
    assert!(failure(&again));
    assert!(again.out.is_empty(), "{}", again.out);
    assert!(again.err.starts_with("error: "), "{}", again.err);
    assert_eq!(fs::read(journal.join("config-a")).unwrap(), before);
}

#[test]
fn each_journal_has_its_own_id() {
    let dir = TempDir::new("two");
    let a = nilperit(&["init", dir.0.join("a").to_str().unwrap()], &env(&dir));
    let b = nilperit(&["init", dir.0.join("b").to_str().unwrap()], &env(&dir));
    assert!(success(&a) && success(&b));
    assert_ne!(journal_id(&a.out), journal_id(&b.out));
}

#[test]
fn wrong_arguments_are_a_usage_error() {
    let env = Environment::default();
    let none = nilperit(&[], &env);
    assert_eq!(none.code, ExitCode::from(2));
    assert!(none.err.contains("Usage"), "{}", none.err);
    let unknown = nilperit(&["frobnicate"], &env);
    assert_eq!(unknown.code, ExitCode::from(2));
    let missing = nilperit(&["init"], &env);
    assert_eq!(missing.code, ExitCode::from(2));
    let flag = nilperit(&["init", "v", "--no-such-flag"], &env);
    assert_eq!(flag.code, ExitCode::from(2));
    assert!(flag.out.is_empty());
    // The options of the earlier design are gone: a journal has no credential or phrase.
    let credential = nilperit(&["init", "v", "--credential", "f"], &env);
    assert_eq!(credential.code, ExitCode::from(2));
    let phrase = nilperit(&["ls", "--journal", "v", "--phrase-file", "f"], &env);
    assert_eq!(phrase.code, ExitCode::from(2));
}

#[test]
fn help_and_version_succeed() {
    let env = Environment::default();
    let help = nilperit(&["--help"], &env);
    assert!(success(&help));
    assert!(help.out.contains("init"), "{}", help.out);
    let init_help = nilperit(&["init", "--help"], &env);
    assert!(success(&init_help));
    assert!(init_help.out.contains("journal"), "{}", init_help.out);
    let version = nilperit(&["--version"], &env);
    assert!(success(&version));
    assert!(version.out.starts_with("nilperit "), "{}", version.out);
}

/// The program itself, started as a process.
#[test]
fn the_program_runs_as_a_process() {
    let dir = TempDir::new("process");
    let journal = dir.0.join("journal");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nilperit"))
        .arg("init")
        .arg(&journal)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(block_on(Store::open_journal(FsTarget::new(&journal))).is_ok());

    // Run again: an error, exit status 1, and a message.
    let again = std::process::Command::new(env!("CARGO_BIN_EXE_nilperit"))
        .arg("init")
        .arg(&journal)
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(1));
    assert!(again.stdout.is_empty());
}
