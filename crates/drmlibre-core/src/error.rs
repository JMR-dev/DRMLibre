//! Error and result types for the DRMLibre engine.
//!
//! The engine never prints or exits; everything is surfaced as an [`Error`] so
//! that both the CLI and a future GUI can decide how to present it.

use std::path::Path;

/// The result type used throughout the engine.
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("zip error: {0}")]
    Zip(#[from] zip::result::ZipError),

    /// The file's type could not be determined from its contents.
    #[error("can't determine the file type of {0}")]
    UnknownFormat(String),

    /// A recognized but intentionally out-of-scope format (PDF, Topaz, PDB, LCP, ...).
    #[error("{0}")]
    UnsupportedFormat(String),

    /// The file is a plain (non-DRMed) container we don't need to touch, or has
    /// no DRM we recognize.
    #[error("no supported Adobe or Kindle DRM was detected in this file")]
    NoDrmDetected,

    /// None of the available keys could decrypt the file.
    #[error("could not find a valid {0} key for {1}")]
    NoValidKey(&'static str, String),

    #[error("config error: {0}")]
    Config(String),

    #[error("decryption failed: {0}")]
    Decrypt(String),

    /// Functionality planned for a later phase.
    #[error("not yet implemented: {0}")]
    NotImplemented(&'static str),
}

impl Error {
    pub(crate) fn unknown_format(path: &Path) -> Error {
        Error::UnknownFormat(path.display().to_string())
    }
}
