//! Native TOML configuration.
//!
//! A fresh, Rust-native schema (intentionally *not* the DeDRM `dedrm.json`
//! format). Auto-extracted keys are written back here so later runs work
//! offline. See [`Config`] for the on-disk shape.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Default config file name, looked up in the current directory.
pub const DEFAULT_CONFIG_NAME: &str = "drmlibre.toml";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub adept: AdeptSection,
    pub passhash: PassHashSection,
    pub kindle: KindleSection,
    pub options: OptionsSection,
}

/// Adobe RSA user keys (DER), hex-encoded.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AdeptSection {
    pub keys: Vec<String>,
}

/// Barnes & Noble / Adobe PassHash keys, base64-encoded.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PassHashSection {
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct KindleSection {
    /// Extracted Kindle-for-PC/Mac key databases (k4i JSON, kept verbatim).
    pub databases: Vec<KindleDatabase>,
    /// eInk Kindle device serial numbers.
    pub serials: Vec<String>,
    /// Mobipocket / Kindle PIDs.
    pub pids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KindleDatabase {
    pub name: String,
    /// The raw k4i JSON document for this key database.
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OptionsSection {
    pub deobfuscate_fonts: bool,
    pub remove_watermarks: bool,
}

impl Default for OptionsSection {
    fn default() -> Self {
        // Match the DeDRM defaults: de-obfuscate fonts, leave watermarks.
        OptionsSection {
            deobfuscate_fonts: true,
            remove_watermarks: false,
        }
    }
}

impl Config {
    /// Load the config from `path`. A missing file yields a default config (not
    /// an error), mirroring the Python CLI's soft handling.
    pub fn load(path: &Path) -> Result<Config> {
        match fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| Error::Config(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(Error::Io(e)),
        }
    }

    /// Write the config to `path` (pretty-printed TOML).
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(path, text)?;
        Ok(())
    }

    /// A one-line-per-category count summary for the `config` command.
    pub fn summary(&self) -> ConfigSummary {
        ConfigSummary {
            adept_keys: self.adept.keys.len(),
            passhash_keys: self.passhash.keys.len(),
            kindle_databases: self.kindle.databases.len(),
            serials: self.kindle.serials.len(),
            pids: self.kindle.pids.len(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigSummary {
    pub adept_keys: usize,
    pub passhash_keys: usize,
    pub kindle_databases: usize,
    pub serials: usize,
    pub pids: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_is_default() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::load(&dir.path().join("nope.toml")).unwrap();
        assert!(cfg.adept.keys.is_empty());
        assert!(cfg.options.deobfuscate_fonts);
        assert!(!cfg.options.remove_watermarks);
    }

    #[test]
    fn round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("drmlibre.toml");
        let mut cfg = Config::default();
        cfg.adept.keys.push("30820abc".into());
        cfg.kindle.serials.push("0123456789ABCDEF".into());
        cfg.save(&path).unwrap();

        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.adept.keys, vec!["30820abc".to_string()]);
        assert_eq!(loaded.summary().adept_keys, 1);
        assert_eq!(loaded.summary().serials, 1);
    }
}
