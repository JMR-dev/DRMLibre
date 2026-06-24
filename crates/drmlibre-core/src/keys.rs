//! Key gathering and storage.
//!
//! Mirrors `remove_drm.py::KeyBundle` / `gather_keys`: keys come from the config
//! file, then the explicit (CLI) inputs, then — only when a decrypt attempt has
//! already failed — lazy platform auto-extraction (added in a later phase).

use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::error::Result;

/// Everything the decryptors might need, gathered from every key source.
#[derive(Debug, Default, Clone)]
pub struct KeyBundle {
    /// Raw DER-encoded Adobe RSA user keys.
    pub adept_userkeys: Vec<Vec<u8>>,
    /// Base64 PassHash strings.
    pub bandn_userkeys: Vec<String>,
    /// `(name, k4i-json)` Kindle key databases.
    pub kindle_databases: Vec<(String, String)>,
    /// eInk Kindle device serials.
    pub serials: Vec<String>,
    /// Mobipocket / Kindle PIDs.
    pub pids: Vec<String>,
    /// Android backup file paths (`backup.ab`, `AmazonSecureStorage.xml`, ...).
    pub android_files: Vec<PathBuf>,
}

/// Explicit, non-config key inputs (typically from CLI flags).
#[derive(Debug, Default, Clone)]
pub struct KeyInputs {
    pub serials: Vec<String>,
    pub pids: Vec<String>,
    pub passphrases: Vec<String>,
    pub key_files: Vec<PathBuf>,
    pub android_backups: Vec<PathBuf>,
}

/// Holds gathered keys plus the bookkeeping needed for lazy auto-extraction.
#[derive(Debug, Default)]
pub struct KeyStore {
    pub bundle: KeyBundle,
    // Guards so we only attempt each local extraction once per run.
    adobe_extracted: bool,
    #[allow(dead_code)] // wired with Kindle-for-PC extraction (later Phase 3 work)
    kindle_extracted: bool,
    /// Adobe keys discovered by auto-extraction, to persist: `(name, DER)`.
    pub new_adept_keys: Vec<(String, Vec<u8>)>,
    /// PassHash keys discovered by auto-extraction, to persist: `(name, base64)`.
    pub new_passhash_keys: Vec<(String, String)>,
}

impl KeyStore {
    /// Auto-extract Adobe keys from a local install (once). Returns whether any
    /// new keys were added to the bundle. Mirrors `_extract_adobe_keys`.
    pub fn ensure_adobe_extracted(&mut self) -> bool {
        if self.adobe_extracted {
            return false;
        }
        self.adobe_extracted = true;
        match crate::extract::adobe_keys() {
            Ok(found) => {
                let mut added = false;
                for (name, der) in found.adept {
                    self.bundle.adept_userkeys.push(der.clone());
                    self.new_adept_keys.push((name, der));
                    added = true;
                }
                for (name, b64) in found.passhash {
                    self.bundle.bandn_userkeys.push(b64.clone());
                    self.new_passhash_keys.push((name, b64));
                    added = true;
                }
                added
            }
            Err(e) => {
                tracing::debug!("Adobe key auto-extraction unavailable: {e}");
                false
            }
        }
    }

    /// Whether auto-extraction found keys that should be written back to config.
    pub fn has_new_keys(&self) -> bool {
        !self.new_adept_keys.is_empty() || !self.new_passhash_keys.is_empty()
    }

    /// Merge any auto-extracted keys into `config` (de-duplicated). Returns true
    /// if the config changed and should be saved.
    pub fn merge_into_config(&self, config: &mut Config) -> bool {
        let mut changed = false;
        for (_name, der) in &self.new_adept_keys {
            let hexkey = hex::encode(der);
            if !config.adept.keys.contains(&hexkey) {
                config.adept.keys.push(hexkey);
                changed = true;
            }
        }
        for (_name, b64) in &self.new_passhash_keys {
            if !config.passhash.keys.contains(b64) {
                config.passhash.keys.push(b64.clone());
                changed = true;
            }
        }
        changed
    }
}

impl KeyStore {
    /// Build a store from the config file and explicit inputs. Auto-extraction
    /// is deferred until a decrypt attempt fails (see the platform extractors).
    pub fn gather(config: &Config, inputs: &KeyInputs) -> KeyStore {
        let mut bundle = KeyBundle::default();

        // 1. Config file.
        for hexkey in &config.adept.keys {
            if let Ok(der) = hex::decode(hexkey) {
                bundle.adept_userkeys.push(der);
            }
        }
        bundle
            .bandn_userkeys
            .extend(config.passhash.keys.iter().cloned());
        for db in &config.kindle.databases {
            bundle
                .kindle_databases
                .push((db.name.clone(), db.data.clone()));
        }
        bundle.serials.extend(config.kindle.serials.iter().cloned());
        bundle.pids.extend(config.kindle.pids.iter().cloned());

        // 2. Explicit (CLI) inputs.
        bundle.serials.extend(inputs.serials.iter().cloned());
        bundle.pids.extend(inputs.pids.iter().cloned());
        bundle
            .bandn_userkeys
            .extend(inputs.passphrases.iter().cloned());
        bundle
            .android_files
            .extend(inputs.android_backups.iter().cloned());
        for keyfile in &inputs.key_files {
            load_key_file(keyfile, &mut bundle);
        }

        KeyStore {
            bundle,
            ..Default::default()
        }
    }
}

/// Load an Adobe `.der` key or a Kindle `.k4i` key file into `bundle`.
///
/// Mirrors `_load_key_file`: a `.k4i` extension or JSON-looking content means a
/// Kindle key database; anything else is treated as a raw Adobe DER user key.
fn load_key_file(path: &Path, bundle: &mut KeyBundle) {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("could not read key file {}: {}", path.display(), e);
            return;
        }
    };

    let looks_like_json = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("k4i"))
        || data.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');

    if looks_like_json {
        if let Ok(text) = String::from_utf8(data.clone()) {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "keyfile".into());
            bundle.kindle_databases.push((name, text));
            return;
        }
    }

    bundle.adept_userkeys.push(data);
}

/// Persist newly discovered keys back into the config (used by auto-extraction).
pub(crate) fn _persist_todo(_config: &mut Config) -> Result<()> {
    // Filled in with Phase 3 auto-extraction.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn gather_merges_config_and_inputs() {
        let mut config = Config::default();
        config.adept.keys.push(hex::encode([0x30, 0x82, 0x01]));
        config.kindle.serials.push("CONFIGSERIAL".into());

        let inputs = KeyInputs {
            serials: vec!["CLISERIAL".into()],
            pids: vec!["PIDPIDPI".into()],
            passphrases: vec!["cGFzcw==".into()],
            ..Default::default()
        };

        let store = KeyStore::gather(&config, &inputs);
        assert_eq!(store.bundle.adept_userkeys, vec![vec![0x30, 0x82, 0x01]]);
        assert_eq!(store.bundle.serials, vec!["CONFIGSERIAL", "CLISERIAL"]);
        assert_eq!(store.bundle.pids, vec!["PIDPIDPI"]);
        assert_eq!(store.bundle.bandn_userkeys, vec!["cGFzcw=="]);
    }

    #[test]
    fn k4i_file_becomes_kindle_db_der_becomes_adept() {
        let dir = tempfile::tempdir().unwrap();

        let k4i = dir.path().join("mine.k4i");
        std::fs::write(&k4i, br#"{"kindle.key.item":"abc"}"#).unwrap();

        let der = dir.path().join("user.der");
        let mut f = std::fs::File::create(&der).unwrap();
        f.write_all(&[0x30, 0x82, 0xAA, 0xBB]).unwrap();

        let inputs = KeyInputs {
            key_files: vec![k4i, der],
            ..Default::default()
        };
        let store = KeyStore::gather(&Config::default(), &inputs);
        assert_eq!(store.bundle.kindle_databases.len(), 1);
        assert_eq!(store.bundle.kindle_databases[0].0, "mine.k4i");
        assert_eq!(
            store.bundle.adept_userkeys,
            vec![vec![0x30, 0x82, 0xAA, 0xBB]]
        );
    }
}
