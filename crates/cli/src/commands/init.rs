//! `nilperit init`: make a new journal.

use crate::cli::InitArgs;
use crate::error::CliError;
use crate::exec::block_on;
use nilperit_crypto::CryptoRng;
use nilperit_journal::create_journal;
use nilperit_target_fs::FsTarget;
use std::io::Write;

/// Makes a journal in the folder (format.md 7.4.1). A journal has no key, no recovery phrase
/// and no credential: it is plain history on a machine that the person controls.
pub fn run<R: CryptoRng>(
    args: &InitArgs,
    out: &mut dyn Write,
    rng: &mut R,
) -> Result<(), CliError> {
    let target = FsTarget::new(&args.journal);
    let journal_id = block_on(create_journal(&target, rng))?;
    writeln!(out, "Journal ID: {journal_id}")?;
    writeln!(
        out,
        "The journal is not encrypted and has no key. Keep it on a machine with full-disk \
         encryption: it holds old versions and deleted items."
    )?;
    out.flush()?;
    Ok(())
}
