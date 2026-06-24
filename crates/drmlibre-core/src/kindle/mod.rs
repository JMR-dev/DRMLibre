//! Amazon Kindle / Mobipocket DRM removal.
//!
//! v0.1 covers MOBI / AZW / AZW3 (this module). Topaz and KFX-ZIP are handled
//! elsewhere / in later phases.

pub mod mobi;
pub mod pc1;
pub mod pid;

use std::path::Path;

use crate::decrypt::Outcome;
use crate::error::{Error, Result};
use crate::keys::KeyBundle;

/// Decrypt a MOBI/AZW book using the gathered serials and PIDs.
pub fn decrypt_mobi(input: &Path, output: &Path, bundle: &KeyBundle) -> Result<Outcome> {
    let book = mobi::MobiBook::load(input)?;
    let (rec209, token) = book.pid_meta_info();

    let mut pidlist: Vec<String> = bundle.pids.clone();
    for serial in &bundle.serials {
        pidlist.extend(pid::get_kindle_pids(&rec209, &token, serial.as_bytes()));
    }
    // Phase 3 will also derive PIDs from Kindle-for-PC key databases (getK4Pids).

    let data = book.process(&pidlist).map_err(|e| match e {
        // Fill in the file path the inner code doesn't know about.
        Error::NoValidKey(kind, _) => Error::NoValidKey(kind, input.display().to_string()),
        other => other,
    })?;

    std::fs::write(output, &data)?;
    Ok(Outcome::Decrypted)
}
