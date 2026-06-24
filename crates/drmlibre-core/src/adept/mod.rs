//! Adobe Digital Editions (ADEPT) DRM removal.
//!
//! Ported from the DeDRM `ineptepub.py` / `epubfontdecrypt.py` /
//! `ignoblekeyGenPassHash.py` sources. ADEPT PDF is intentionally out of scope
//! for v0.1.

pub mod encryption_xml;
pub mod epub;
pub mod fonts;
pub mod hardening;
pub mod passhash;

pub use epub::{decrypt_epub, UserKey};
