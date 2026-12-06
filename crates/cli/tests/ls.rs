//! `nilperit ls`: the sources of a journal and the items of a source. No key is needed.

mod common;

use common::{Made, TempDir, block_on, env, init, nilperit, write};
use nilperit_format::SourceId;
use nilperit_journal::source_id;
use nilperit_reader::Vault;
use nilperit_reader::layout::pack_path;
use nilperit_target_fs::FsTarget;
use std::fs;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

fn sync(made: &Made, folder: &Path, dir: &TempDir) -> common::Outcome {
    nilperit(
        &[
            "sync",
            folder.to_str().unwrap(),
            "--journal",
            made.journal.to_str().unwrap(),
        ],
        &env(dir),
    )
}

fn ls(made: &Made, dir: &TempDir, extra: &[&str]) -> common::Outcome {
    let mut args = vec!["ls", "--journal", made.journal.to_str().unwrap()];
    args.extend_from_slice(extra);
    nilperit(&args, &env(dir))
}

fn id_of(_made: &Made, name: &str) -> SourceId {
    source_id(name).unwrap()
}

/// Sets the modification time of a file to a time in seconds since 1970.
fn set_time(path: &Path, seconds: u64) {
    let file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
        .unwrap();
}

/// A journal with one source that has a few files.
fn filled(name: &str) -> (TempDir, Made, std::path::PathBuf) {
    let dir = TempDir::new(name);
    let made = init(&dir, "journal");
    let folder = dir.0.join("data");
    write(&folder, "b.txt", b"bravo");
    write(&folder, "a.txt", &vec![1u8; 1500]);
    write(&folder, "a/z.txt", b"zulu");
    set_time(&folder.join("b.txt"), 1_700_000_000);
    let synced = sync(&made, &folder, &dir);
    assert!(synced.succeeded(), "{}", synced.err);
    (dir, made, folder)
}

#[test]
fn the_overview_shows_each_source_with_its_id_its_items_and_its_last_snapshot() {
    let (dir, made, folder) = filled("overview");
    let outcome = ls(&made, &dir, &[]);
    assert!(outcome.succeeded(), "{}", outcome.err);
    assert_eq!(outcome.err, "");
    let id = id_of(&made, &folder.to_string_lossy());
    assert!(
        outcome
            .out
            .contains("Sources in the journal (1). Times are UTC."),
        "{}",
        outcome.out
    );
    assert!(outcome.out.contains(&format!("{id}")), "{}", outcome.out);
    assert!(outcome.out.contains("3 items"), "{}", outcome.out);
    let line = outcome
        .out
        .lines()
        .find(|l| l.contains(&format!("{id}")))
        .unwrap();
    // The time of the last snapshot is a date and a time.
    let time = line.split("last snapshot ").nth(1).unwrap();
    assert_eq!(time.len(), "2023-11-14 22:13".len(), "{line}");
    assert!(
        outcome.out.contains("Use --name or --source-id"),
        "{}",
        outcome.out
    );
    // No file name is in the overview.
    assert!(!outcome.out.contains("a.txt"), "{}", outcome.out);
}

#[test]
fn a_journal_without_sources_says_so() {
    let dir = TempDir::new("empty");
    let made = init(&dir, "journal");
    let outcome = ls(&made, &dir, &[]);
    assert!(outcome.succeeded(), "{}", outcome.err);
    assert_eq!(outcome.out, "The journal has no sources yet.\n");
}

#[test]
fn the_items_of_a_source_are_listed_sorted_with_size_and_time() {
    let (dir, made, folder) = filled("items");
    let name = folder.to_string_lossy().into_owned();
    let outcome = ls(&made, &dir, &["--name", &name]);
    assert!(outcome.succeeded(), "{}", outcome.err);
    let lines: Vec<&str> = outcome.out.lines().collect();
    assert!(
        lines[0].starts_with("3 items in the source, as of "),
        "{}",
        lines[0]
    );
    // Sorted by the bytes of the name: `a.txt`, then `a/z.txt` (the dot is before the
    // slash), then `b.txt`.
    assert!(lines[1].ends_with("  a.txt"), "{}", lines[1]);
    assert!(lines[2].ends_with("  a/z.txt"), "{}", lines[2]);
    assert!(lines[3].ends_with("  b.txt"), "{}", lines[3]);
    assert!(lines[1].contains("1.5 KiB"), "{}", lines[1]);
    assert!(lines[2].contains("4 B"), "{}", lines[2]);
    // The time that the file has: 1700000000 is 2023-11-14 22:13 in UTC.
    assert!(lines[3].contains("5 B"), "{}", lines[3]);
    assert!(lines[3].contains("2023-11-14 22:13"), "{}", lines[3]);

    // The ID selects the same source, in small or capital letters.
    let id = id_of(&made, &name).to_string();
    for text in [id.clone(), id.to_uppercase()] {
        let by_id = ls(&made, &dir, &["--source-id", &text]);
        assert_eq!(by_id.out, outcome.out);
    }
}

#[test]
fn a_source_that_the_journal_does_not_have_and_bad_arguments_are_errors() {
    let (dir, made, _) = filled("errors");
    let unknown = ls(&made, &dir, &["--name", "nothing here"]);
    assert!(unknown.failed());
    assert!(unknown.err.contains("no source"), "{}", unknown.err);
    let empty = ls(&made, &dir, &["--name", ""]);
    assert!(empty.failed());
    // A bad ID is an error about the ID.
    for bad in [
        "zz",
        "abc",
        &"g".repeat(32),
        &"é".repeat(16),
        &"0".repeat(33),
    ] {
        let outcome = ls(&made, &dir, &["--source-id", bad]);
        assert!(outcome.failed(), "{bad}");
        assert!(outcome.err.contains("32 hexadecimal"), "{}", outcome.err);
    }
    // Two ways to name the source are a usage error.
    let both = ls(
        &made,
        &dir,
        &["--name", "x", "--source-id", &"0".repeat(32)],
    );
    assert!(both.exited_with(2));
    let no_vault = nilperit(&["ls"], &env(&dir));
    assert!(no_vault.exited_with(2));
}

#[test]
fn a_folder_that_is_not_a_journal_is_an_error() {
    let dir = TempDir::new("notjournal");
    let nothing = dir.0.join("nothing");
    fs::create_dir_all(&nothing).unwrap();
    let outcome = nilperit(&["ls", "--journal", nothing.to_str().unwrap()], &env(&dir));
    assert!(outcome.failed());
    assert!(
        outcome.err.contains("no valid journal config"),
        "{}",
        outcome.err
    );
}

#[test]
fn damage_is_reported_and_the_rest_of_the_journal_is_listed() {
    let (dir, made, folder) = filled("damage");
    let name = folder.to_string_lossy().into_owned();

    // Damage one item record: flip a byte inside its packed object. The pack, its table
    // and its footer stay valid, so the other items can still be read.
    let target = FsTarget::new(&made.journal);
    let vault = block_on(Vault::open_journal(&target)).unwrap();
    let index = block_on(vault.scan_packs()).unwrap();
    let (pack, entry) = index
        .packs()
        .find_map(|pack| {
            pack.table()
                .entries
                .iter()
                .find(|e| e.object_type == 4)
                .map(|e| (pack.name(), e.clone()))
        })
        .unwrap();
    let path = made.journal.join(pack_path(pack));
    let mut bytes = fs::read(&path).unwrap();
    bytes[entry.offset as usize + 30] ^= 1;
    fs::write(&path, bytes).unwrap();

    let outcome = ls(&made, &dir, &["--name", &name]);
    assert!(outcome.exited_with(3), "{} {}", outcome.out, outcome.err);
    assert!(
        outcome.out.contains("3 items in the source"),
        "{}",
        outcome.out
    );
    assert_eq!(
        outcome.out.matches("(cannot be read: item ").count(),
        1,
        "{}",
        outcome.out
    );
    assert!(
        outcome.err.contains("1 item could not be read"),
        "{}",
        outcome.err
    );
    // The other two items are listed with their names.
    assert_eq!(
        outcome.out.lines().filter(|l| l.ends_with(".txt")).count(),
        2
    );
}

#[test]
fn a_journal_with_no_pack_that_opens_still_shows_its_sources() {
    let (dir, made, folder) = filled("nopacks");
    // Damage the footer of every pack: none of them opens.
    let mut packs = Vec::new();
    collect(&made.journal.join("packs"), &mut packs);
    assert!(!packs.is_empty());
    for pack in &packs {
        let mut bytes = fs::read(pack).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(pack, bytes).unwrap();
    }

    // The overview needs only the snapshot headers, and says what is wrong.
    let overview = ls(&made, &dir, &[]);
    assert!(overview.exited_with(3), "{} {}", overview.out, overview.err);
    assert!(
        overview.out.contains("the journal cannot be read"),
        "{}",
        overview.out
    );
    assert!(
        overview.err.contains("could not be opened"),
        "{}",
        overview.err
    );

    // The items of the source cannot be listed, and the error says why.
    let name = folder.to_string_lossy().into_owned();
    let items = ls(&made, &dir, &["--name", &name]);
    assert!(items.failed());
    assert!(items.err.contains("journal"), "{}", items.err);
}

fn collect(path: &Path, files: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(path).unwrap().flatten() {
        if entry.path().is_dir() {
            collect(&entry.path(), files);
        } else {
            files.push(entry.path());
        }
    }
}

#[test]
fn the_program_lists_as_a_process() {
    let (_dir, made, folder) = filled("process");
    let name = folder.to_string_lossy().into_owned();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nilperit"))
        .args(["ls", "--journal"])
        .arg(&made.journal)
        .args(["--name", &name])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(out.contains("3 items in the source"), "{out}");
    assert!(out.contains("a/z.txt"), "{out}");
}
