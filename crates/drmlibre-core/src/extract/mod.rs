//! Local key auto-extraction from an installed Adobe Digital Editions (and, in
//! later work, Kindle for PC). Platform-specific and best-effort: a failure
//! here is not fatal, it just means the user must supply a key.
//!
//! Windows is implemented (DPAPI + registry + CPUID, ported from
//! `adobekey.py`). macOS and Kindle `.kinf` extraction are still to come.

use crate::error::Result;

/// Keys recovered from a local install.
#[derive(Default, Debug)]
pub struct ExtractedKeys {
    /// Adobe ADEPT RSA user keys: `(name, DER bytes)`.
    pub adept: Vec<(String, Vec<u8>)>,
    /// B&N / Adobe PassHash keys: `(name, base64)`.
    pub passhash: Vec<(String, String)>,
}

#[cfg(windows)]
mod win;

/// Extract Adobe keys from the local Adobe Digital Editions activation.
#[cfg(windows)]
pub fn adobe_keys() -> Result<ExtractedKeys> {
    win::adobe_keys()
}

#[cfg(not(windows))]
pub fn adobe_keys() -> Result<ExtractedKeys> {
    Err(crate::error::Error::UnsupportedFormat(
        "automatic Adobe key extraction is currently only implemented on Windows; \
         pass a key with --key"
            .into(),
    ))
}
