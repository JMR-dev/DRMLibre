//! Top-level decryption dispatch.
//!
//! Maps a detected [`Format`] to the right engine. The engines themselves are
//! filled in phase by phase; until then a supported-but-unbuilt format returns
//! [`Error::NotImplemented`].

use std::path::Path;

use crate::adept::{self, UserKey};
use crate::config::OptionsSection;
use crate::error::{Error, Result};
use crate::format::Format;
use crate::keys::KeyBundle;
use crate::keys::KeyStore;

/// Per-run options (currently EPUB post-processing toggles).
#[derive(Debug, Clone)]
pub struct Options {
    pub deobfuscate_fonts: bool,
    pub remove_watermarks: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            deobfuscate_fonts: true,
            remove_watermarks: false,
        }
    }
}

impl From<&OptionsSection> for Options {
    fn from(o: &OptionsSection) -> Self {
        Options {
            deobfuscate_fonts: o.deobfuscate_fonts,
            remove_watermarks: o.remove_watermarks,
        }
    }
}

/// What happened to a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// DRM was removed and `output` was written.
    Decrypted,
    /// The file had no DRM; the caller should copy the input verbatim.
    AlreadyDrmFree,
}

/// Remove DRM from `input`, writing the result to `output`.
pub fn decrypt(
    input: &Path,
    output: &Path,
    keys: &mut KeyStore,
    opts: &Options,
) -> Result<Outcome> {
    let format = Format::detect(input)?;
    tracing::info!("{} detected as {}", input.display(), format.label());
    decrypt_as(format, input, output, keys, opts)
}

/// Like [`decrypt`] but with an already-known format (useful for tests/GUIs).
pub fn decrypt_as(
    format: Format,
    input: &Path,
    output: &Path,
    keys: &mut KeyStore,
    opts: &Options,
) -> Result<Outcome> {
    match format {
        Format::AdeptEpub => decrypt_adept_epub(input, output, keys, opts),
        Format::AdeptPassHashEpub => decrypt_passhash_epub(input, output, keys, opts),
        Format::Mobi => crate::kindle::decrypt_mobi(input, output, &keys.bundle),
        Format::KfxZip => Err(Error::NotImplemented("KFX-ZIP (phase 4)")),

        Format::Pdf => Err(Error::UnsupportedFormat(
            "ADEPT PDF is not supported by DRMLibre v0.1.".into(),
        )),
        Format::Topaz => Err(Error::UnsupportedFormat(
            "Kindle Topaz is not supported by DRMLibre v0.1.".into(),
        )),
        Format::Pdb => Err(Error::UnsupportedFormat(
            "eReader (.pdb) files are not supported by DRMLibre.".into(),
        )),
        Format::Lcp => Err(Error::UnsupportedFormat(
            "Readium LCP files are not supported by DRMLibre.".into(),
        )),
        Format::Zip => Err(Error::NoDrmDetected),
    }
}

fn decrypt_adept_epub(
    input: &Path,
    output: &Path,
    keys: &mut KeyStore,
    opts: &Options,
) -> Result<Outcome> {
    if let Some(outcome) = try_adept_keys(&keys.bundle, input, output, opts)? {
        return Ok(outcome);
    }
    // None of the supplied keys fit; try auto-extracting from a local install.
    if keys.ensure_adobe_extracted() {
        if let Some(outcome) = try_adept_keys(&keys.bundle, input, output, opts)? {
            return Ok(outcome);
        }
    }
    Err(Error::NoValidKey("Adobe", input.display().to_string()))
}

fn decrypt_passhash_epub(
    input: &Path,
    output: &Path,
    keys: &mut KeyStore,
    opts: &Options,
) -> Result<Outcome> {
    if let Some(outcome) = try_passhash_keys(&keys.bundle, input, output, opts)? {
        return Ok(outcome);
    }
    if keys.ensure_adobe_extracted() {
        if let Some(outcome) = try_passhash_keys(&keys.bundle, input, output, opts)? {
            return Ok(outcome);
        }
    }
    Err(Error::NoValidKey("PassHash", input.display().to_string()))
}

/// Try every RSA user key; `Ok(Some(_))` once one fits (or the file is already
/// DRM-free), `Ok(None)` if none of the keys worked.
fn try_adept_keys(
    bundle: &KeyBundle,
    input: &Path,
    output: &Path,
    opts: &Options,
) -> Result<Option<Outcome>> {
    for der in &bundle.adept_userkeys {
        match adept::decrypt_epub(input, output, UserKey::Rsa(der), opts) {
            Ok(outcome) => return Ok(Some(outcome)),
            Err(e) => tracing::debug!("Adobe key did not fit: {e}"),
        }
    }
    Ok(None)
}

fn try_passhash_keys(
    bundle: &KeyBundle,
    input: &Path,
    output: &Path,
    opts: &Options,
) -> Result<Option<Outcome>> {
    for pw in &bundle.bandn_userkeys {
        match adept::decrypt_epub(input, output, UserKey::PassHash(pw), opts) {
            Ok(outcome) => return Ok(Some(outcome)),
            Err(e) => tracing::debug!("PassHash key did not fit: {e}"),
        }
    }
    Ok(None)
}
