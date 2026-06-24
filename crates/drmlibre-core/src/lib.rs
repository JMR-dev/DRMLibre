//! # drmlibre-core
//!
//! The DRM-removal engine behind the `drmlibre` CLI. It removes DRM from Amazon
//! Kindle and Adobe Digital Editions ebooks. The algorithms are ported from
//! [DeDRM_tools](https://github.com/noDRM/DeDRM_tools) (GPLv3); this crate is
//! therefore GPL-3.0-or-later.
//!
//! ## Design
//!
//! The engine is UI-agnostic: it never prints or exits. Everything is surfaced
//! as a [`Result`]/[`Error`], and progress is emitted through the `tracing`
//! facade so the CLI (and a future GUI) can render it however they like.
//!
//! Typical use:
//!
//! ```no_run
//! use std::path::Path;
//! use drmlibre_core::{Config, KeyStore, KeyInputs, Options, decrypt};
//!
//! let config = Config::load(Path::new("drmlibre.toml"))?;
//! let inputs = KeyInputs { serials: vec!["0123456789ABCDEF".into()], ..Default::default() };
//! let mut keys = KeyStore::gather(&config, &inputs);
//! let opts = Options::from(&config.options);
//! decrypt(Path::new("book.azw"), Path::new("book.mobi"), &mut keys, &opts)?;
//! # Ok::<(), drmlibre_core::Error>(())
//! ```

mod adept;
pub mod config;
mod crypto;
mod decrypt;
mod error;
mod extract;
pub mod format;
mod keys;
mod kindle;
mod xmlutil;

pub use config::{Config, ConfigSummary};
pub use decrypt::{decrypt, decrypt_as, Options, Outcome};
pub use error::{Error, Result};
pub use format::Format;
pub use keys::{KeyBundle, KeyInputs, KeyStore};

/// Generate a Barnes & Noble / Adobe "PassHash" key (base64) from an account
/// name and credit-card number. See the `passhash` CLI command.
pub fn generate_passhash(name: &str, ccn: &str) -> Result<String> {
    adept::passhash::generate_key(name, ccn)
}
