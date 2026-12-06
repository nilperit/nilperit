//! The code blocks of Appendix A of `docs/format.md` and the files in `vectors/` must be the same.
//!
//! The vectors are the part of the specification that a test can check. Without this test, the
//! document and the files that the tests read can drift apart without anyone noticing.

/// The clause that starts each code block of Appendix A, and the file that holds the block.
const VECTORS: [(&str, &str); 16] = [
    ("A.1.1.", include_str!("../vectors/a01_1_envelope.hex")),
    (
        "A.6.2.",
        include_str!("../vectors/a06_2_content_object.hex"),
    ),
    ("A.7.1.", include_str!("../vectors/a07_1_deflate_hello.hex")),
    ("A.8.5.", include_str!("../vectors/a08_5_sealed_pack.hex")),
    (
        "A.9.1.",
        include_str!("../vectors/a09_1_recovery_phrase.txt"),
    ),
    (
        "A.9.5.",
        include_str!("../vectors/a09_5_vault_config_file.hex"),
    ),
    ("A.10.2.", include_str!("../vectors/a10_2_item_record.hex")),
    ("A.10.3.", include_str!("../vectors/a10_3_delta_entry.hex")),
    (
        "A.10.4.",
        include_str!("../vectors/a10_4_snapshot_header_vault.hex"),
    ),
    (
        "A.10.5.",
        include_str!("../vectors/a10_5_snapshot_header_file_vault.hex"),
    ),
    ("A.11.1.", include_str!("../vectors/a11_1_writer_lock.hex")),
    ("A.12.4.", include_str!("../vectors/a12_4_pack_none.hex")),
    (
        "A.13.1.1.",
        include_str!("../vectors/a13_1_1_config_file_journal.hex"),
    ),
    (
        "A.13.2.",
        include_str!("../vectors/a13_2_snapshot_header_journal.hex"),
    ),
    (
        "A.13.3.",
        include_str!("../vectors/a13_3_snapshot_header_file_journal.hex"),
    ),
    ("A.14.2.", include_str!("../vectors/a14_2_keyslots.hex")),
];

/// The text without any white space (a line break, or a space between bytes).
fn squeezed(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

fn appendix() -> &'static str {
    let document = include_str!("../../../docs/format.md");
    let start = document
        .find("## Appendix A.")
        .expect("format.md has no Appendix A");
    &document[start..]
}

/// The code blocks of the appendix, each with the clause that comes before it.
fn blocks() -> Vec<(String, String)> {
    let text = appendix().replace("\r\n", "\n");
    let mut result = Vec::new();
    let mut clause = String::new();
    let mut inside = false;
    let mut current = String::new();
    for line in text.lines() {
        if line.starts_with("```") {
            if inside {
                result.push((clause.clone(), current.clone()));
                current.clear();
            }
            inside = !inside;
        } else if inside {
            current.push_str(line);
            current.push('\n');
        } else if let Some(first) = line
            .split_whitespace()
            .next()
            .filter(|first| first.starts_with("A.") && first.ends_with('.'))
        {
            clause = first.to_string();
        }
    }
    result
}

#[test]
fn every_code_block_of_appendix_a_is_in_a_vector_file() {
    let blocks = blocks();
    for (clause, content) in &blocks {
        let file = VECTORS
            .iter()
            .find(|(name, _)| name == clause)
            .unwrap_or_else(|| panic!("the block of {clause} has no file in crates/fuzz/vectors"));
        // The recovery phrase has words. The other blocks are hexadecimal, so spaces do not matter.
        assert_eq!(
            squeezed(content),
            squeezed(file.1),
            "the block of {clause} is not the same as its file"
        );
    }
}

#[test]
fn every_vector_file_is_a_block_of_appendix_a() {
    let blocks = blocks();
    assert_eq!(
        blocks.len(),
        VECTORS.len(),
        "a block and a file do not go together"
    );
    for (clause, _) in VECTORS {
        assert!(
            blocks.iter().any(|(name, _)| name == clause),
            "{clause} has a file but no block in format.md"
        );
    }
}

#[test]
fn the_vector_files_are_hexadecimal_or_the_phrase() {
    for (clause, file) in VECTORS {
        let text = squeezed(file);
        assert!(!text.is_empty(), "{clause} is empty");
        if clause != "A.9.1." {
            assert!(
                text.len().is_multiple_of(2) && text.chars().all(|c| c.is_ascii_hexdigit()),
                "{clause} is not hexadecimal"
            );
        }
    }
}
