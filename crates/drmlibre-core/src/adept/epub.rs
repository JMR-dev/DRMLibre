//! ADEPT EPUB decryption — the port of `ineptepub.py::decryptBook`.
//!
//! Flow: read `rights.xml` for the wrapped book key, unwrap it (RSA for ADEPT,
//! AES for PassHash, with an optional hardening layer), then walk the container
//! decrypting every AES-128-CBC entry listed in `encryption.xml`. Font entries
//! are left obfuscated (and kept in `encryption.xml`) unless `deobfuscate_fonts`
//! is set, in which case they are de-obfuscated and dropped from the manifest.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, Write};
use std::path::Path;

use base64::Engine;
use zip::write::SimpleFileOptions;

use crate::adept::{encryption_xml, fonts, hardening, passhash};
use crate::crypto;
use crate::decrypt::{Options, Outcome};
use crate::error::{Error, Result};
use crate::xmlutil;

/// The kind of user key being tried against the book.
pub enum UserKey<'a> {
    /// Adobe ADEPT: a DER-encoded RSA private key.
    Rsa(&'a [u8]),
    /// B&N / Adobe PassHash: a base64 key string.
    PassHash(&'a str),
}

const RIGHTS: &str = "META-INF/rights.xml";
const ENCRYPTION: &str = "META-INF/encryption.xml";
const MIMETYPE: &str = "mimetype";

/// Decrypt `input` to `output` using `key`. Returns [`Outcome::AlreadyDrmFree`]
/// if the file isn't ADEPT-protected, or an error if `key` doesn't fit (so the
/// caller can try another key).
pub fn decrypt_epub(input: &Path, output: &Path, key: UserKey, opts: &Options) -> Result<Outcome> {
    let file = std::fs::File::open(input)?;
    let mut zip = zip::ZipArchive::new(file)?;

    let names: Vec<String> = zip.file_names().map(|s| s.to_string()).collect();
    let has = |n: &str| names.iter().any(|x| x == n);
    if !has(RIGHTS) || !has(ENCRYPTION) {
        return Ok(Outcome::AlreadyDrmFree);
    }

    // 1. rights.xml -> wrapped book key + keyType.
    let rights = read_entry(&mut zip, RIGHTS)?;
    let (enc_key_b64, keytype) = encrypted_key(&rights)?;

    // 2. Unwrap to the 16-byte content key.
    let bookkey = match key {
        UserKey::Rsa(der) => {
            let mut wrapped = b64decode(&enc_key_b64)?;
            let kt: i64 = keytype.trim().parse().unwrap_or(0);
            if kt > 2 {
                wrapped = hardening::remove_hardening(&rights, &keytype, &wrapped)?;
            }
            crypto::rsa_pkcs1v15_decrypt(der, &wrapped)?
        }
        UserKey::PassHash(pw) => passhash::unwrap_bookkey(pw, &enc_key_b64)?,
    };
    if bookkey.len() != 16 {
        return Err(Error::Decrypt(format!(
            "unexpected book-key length {}",
            bookkey.len()
        )));
    }

    // 3. Classify encryption.xml entries.
    let encryption = read_entry(&mut zip, ENCRYPTION)?;
    let entries = encryption_xml::parse_entries(&encryption)?;

    // DRM content: uri -> needs_decompress.
    let mut content: HashMap<String, bool> = HashMap::new();
    // Fonts we will de-obfuscate: uri -> (algorithm, key bytes).
    let mut fonts_to_deob: HashMap<String, (String, Vec<u8>)> = HashMap::new();

    let font_keys = if opts.deobfuscate_fonts {
        fonts::derive_keys(&mut zip)
    } else {
        fonts::FontKeys::default()
    };

    for e in &entries {
        if e.is_drm_content() {
            content.insert(e.uri.clone(), e.needs_decompress());
        } else if opts.deobfuscate_fonts {
            if let Some(k) = font_keys.key_for(&e.algorithm) {
                fonts_to_deob.insert(e.uri.clone(), (e.algorithm.clone(), k.to_vec()));
            }
        }
    }

    // Everything we handled is removed from the rewritten encryption.xml.
    let mut remove_uris: HashSet<String> = content.keys().cloned().collect();
    remove_uris.extend(fonts_to_deob.keys().cloned());

    // 4. Write the output container.
    let out_file = std::fs::File::create(output)?;
    let mut writer = zip::ZipWriter::new(out_file);
    let stored = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let deflated =
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    // mimetype first, stored.
    if has(MIMETYPE) {
        let data = read_entry(&mut zip, MIMETYPE)?;
        writer.start_file(MIMETYPE, stored)?;
        writer.write_all(&data)?;
    }

    for name in &names {
        if name == MIMETYPE || name == RIGHTS {
            continue;
        }
        if name == ENCRYPTION {
            match encryption_xml::rewrite(&encryption, &remove_uris)? {
                Some(xml) => {
                    writer.start_file(name, deflated)?;
                    writer.write_all(&xml)?;
                }
                None => continue, // nothing left to declare; drop the file
            }
            continue;
        }

        let data = read_entry(&mut zip, name)?;
        let out_data = if let Some(&decompress) = content.get(name) {
            decrypt_content(&bookkey, &data, decompress)?
        } else if let Some((alg, k)) = fonts_to_deob.get(name) {
            fonts::deobfuscate(alg, k, &data)
        } else {
            data
        };
        writer.start_file(name, deflated)?;
        writer.write_all(&out_data)?;
    }

    writer.finish()?;
    Ok(Outcome::Decrypted)
}

/// Decrypt one AES-128-CBC content entry: null IV, discard the first 16 bytes
/// (a throwaway pad block), strip the trailing pad count, then optionally
/// raw-inflate. Mirrors `ineptepub.py::Decryptor.decrypt`.
fn decrypt_content(bookkey: &[u8], data: &[u8], decompress: bool) -> Result<Vec<u8>> {
    let pt = crypto::aes128_cbc_decrypt_nopad(bookkey, &[0u8; 16], data)?;
    // The first 16 bytes are a throwaway pad block, so there must be at least
    // one more block after them before we can read the trailing pad length.
    if pt.len() <= 16 {
        return Err(Error::Decrypt("ciphertext too short".into()));
    }
    let pt = &pt[16..];
    let pad = *pt.last().unwrap() as usize;
    if pad == 0 || pad > pt.len() {
        return Err(Error::Decrypt("invalid content padding".into()));
    }
    let pt = &pt[..pt.len() - pad];
    if decompress {
        Ok(crypto::raw_inflate(pt).unwrap_or_else(|| pt.to_vec()))
    } else {
        Ok(pt.to_vec())
    }
}

/// Read `<encryptedKey>` text and its `keyType` attribute from rights.xml.
fn encrypted_key(rights: &[u8]) -> Result<(String, String)> {
    let text = xmlutil::first_element_text(rights, "encryptedKey")
        .ok_or_else(|| Error::Decrypt("rights.xml has no <encryptedKey>".into()))?;
    let keytype = xmlutil::first_element_attr(rights, "encryptedKey", "keyType")
        .unwrap_or_else(|| "0".into());
    Ok((text, keytype))
}

fn read_entry<R: Read + Seek>(zip: &mut zip::ZipArchive<R>, name: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    zip.by_name(name)?.read_to_end(&mut buf)?;
    Ok(buf)
}

fn b64decode(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| Error::Decrypt(format!("bad base64: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    const PLAIN_XHTML: &[u8] = b"<html><body><p>Hello, DRM-free world!</p></body></html>";
    const PLAIN_RAW: &[u8] = b"\x00\x01\x02 some uncompressed bytes \xfe\xff";
    const PLAIN_CSS: &[u8] = b"body { color: black; }";

    /// Encrypt content the way Adobe ADEPT does: a throwaway 16-byte pad block,
    /// then the (optionally raw-deflated) content, PKCS#7-padded, AES-128-CBC
    /// with a null IV.
    fn adobe_encrypt(bookkey: &[u8; 16], plaintext: &[u8], compress: bool) -> Vec<u8> {
        let content = if compress {
            let mut e =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(plaintext).unwrap();
            e.finish().unwrap()
        } else {
            plaintext.to_vec()
        };
        let mut body = vec![0u8; 16];
        body.extend_from_slice(&content);
        let pad = 16 - (body.len() % 16);
        body.extend(std::iter::repeat_n(pad as u8, pad));
        crate::crypto::aes128_cbc_encrypt_nopad(bookkey, &[0u8; 16], &body).unwrap()
    }

    fn rights_xml(encrypted_key_b64: &str) -> Vec<u8> {
        format!(
            r#"<adept:rights xmlns:adept="http://ns.adobe.com/adept">
  <adept:licenseToken><adept:encryptedKey>{encrypted_key_b64}</adept:encryptedKey></adept:licenseToken>
</adept:rights>"#
        )
        .into_bytes()
    }

    const ENCRYPTION_XML: &[u8] = br#"<encryption xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
  <enc:EncryptedData>
    <enc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
    <enc:CipherData><enc:CipherReference URI="OEBPS/ch1.xhtml"/></enc:CipherData>
  </enc:EncryptedData>
  <enc:EncryptedData>
    <enc:EncryptionMethod Algorithm="http://ns.adobe.com/adept/xmlenc#aes128-cbc-uncompressed"/>
    <enc:CipherData><enc:CipherReference URI="OEBPS/raw.bin"/></enc:CipherData>
  </enc:EncryptedData>
</encryption>"#;

    fn build_epub(path: &Path, bookkey: &[u8; 16], encrypted_key_b64: &str) {
        let f = std::fs::File::create(path).unwrap();
        let mut z = zip::ZipWriter::new(f);
        let stored =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        let defl =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        z.start_file("mimetype", stored).unwrap();
        z.write_all(b"application/epub+zip").unwrap();
        z.start_file("META-INF/container.xml", defl).unwrap();
        z.write_all(br#"<?xml version="1.0"?><container xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="OEBPS/content.opf"/></rootfiles></container>"#).unwrap();
        z.start_file("META-INF/rights.xml", defl).unwrap();
        z.write_all(&rights_xml(encrypted_key_b64)).unwrap();
        z.start_file("META-INF/encryption.xml", defl).unwrap();
        z.write_all(ENCRYPTION_XML).unwrap();
        z.start_file("OEBPS/ch1.xhtml", defl).unwrap();
        z.write_all(&adobe_encrypt(bookkey, PLAIN_XHTML, true))
            .unwrap();
        z.start_file("OEBPS/raw.bin", defl).unwrap();
        z.write_all(&adobe_encrypt(bookkey, PLAIN_RAW, false))
            .unwrap();
        z.start_file("OEBPS/style.css", defl).unwrap();
        z.write_all(PLAIN_CSS).unwrap();
        z.finish().unwrap();
    }

    fn read_out(path: &Path, name: &str) -> Option<Vec<u8>> {
        let f = std::fs::File::open(path).unwrap();
        let mut z = zip::ZipArchive::new(f).unwrap();
        let mut buf = Vec::new();
        use std::io::Read as _;
        z.by_name(name).ok()?.read_to_end(&mut buf).ok()?;
        Some(buf)
    }

    /// Test-only escape hatch for the `rand_core` version skew: `rsa` 0.9 still
    /// requires an `rand_core` 0.6 RNG for key generation, while `rand` 0.10
    /// exposes `rand_core` 0.10. `RandCompat` wraps a modern RNG and
    /// re-implements `rand_core` 0.6's `RngCore`/`CryptoRng` over it, delegating
    /// to the new (infallible) methods. Implementing both satisfies `rand_core`
    /// 0.6's blanket `CryptoRngCore` impl — exactly what `rsa` keygen wants.
    ///
    /// The `CryptoRng` bound is preserved (we only wrap RNGs the new crate still
    /// marks cryptographically secure), so this is a pure trait-version shim that
    /// does not weaken the randomness.
    struct RandCompat<R>(R);

    impl<R: rand::Rng> rand_core_06::RngCore for RandCompat<R> {
        fn next_u32(&mut self) -> u32 {
            rand::Rng::next_u32(&mut self.0)
        }
        fn next_u64(&mut self) -> u64 {
            rand::Rng::next_u64(&mut self.0)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            rand::Rng::fill_bytes(&mut self.0, dest)
        }
        fn try_fill_bytes(
            &mut self,
            dest: &mut [u8],
        ) -> std::result::Result<(), rand_core_06::Error> {
            // `fill_bytes` is infallible in rand_core 0.10.
            rand::Rng::fill_bytes(&mut self.0, dest);
            Ok(())
        }
    }

    impl<R: rand::CryptoRng> rand_core_06::CryptoRng for RandCompat<R> {}

    fn make_rsa() -> (Vec<u8>, rsa::RsaPublicKey) {
        use rsa::pkcs8::EncodePrivateKey;
        let mut rng = RandCompat(rand::rng());
        let priv_key = rsa::RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let der = priv_key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        let pub_key = rsa::RsaPublicKey::from(&priv_key);
        (der, pub_key)
    }

    #[test]
    fn roundtrip_adept_epub_rsa() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("book.epub");
        let output = dir.path().join("out.epub");

        let (der, pub_key) = make_rsa();
        let bookkey = [0x5Au8; 16];
        let mut rng = RandCompat(rand::rng());
        let enc_key = pub_key
            .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &bookkey)
            .unwrap();
        let enc_key_b64 = base64::engine::general_purpose::STANDARD.encode(enc_key);

        build_epub(&input, &bookkey, &enc_key_b64);

        let opts = Options {
            deobfuscate_fonts: false,
            remove_watermarks: false,
        };
        let outcome = decrypt_epub(&input, &output, UserKey::Rsa(&der), &opts).unwrap();
        assert_eq!(outcome, Outcome::Decrypted);

        assert_eq!(read_out(&output, "OEBPS/ch1.xhtml").unwrap(), PLAIN_XHTML);
        assert_eq!(read_out(&output, "OEBPS/raw.bin").unwrap(), PLAIN_RAW);
        assert_eq!(read_out(&output, "OEBPS/style.css").unwrap(), PLAIN_CSS);
        assert_eq!(
            read_out(&output, "mimetype").unwrap(),
            b"application/epub+zip"
        );
        // DRM metadata is gone; both encrypted entries were removed so the whole
        // encryption.xml is dropped.
        assert!(read_out(&output, "META-INF/rights.xml").is_none());
        assert!(read_out(&output, "META-INF/encryption.xml").is_none());
    }

    #[test]
    fn wrong_rsa_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("book.epub");
        let output = dir.path().join("out.epub");

        let (_der, pub_key) = make_rsa();
        let (other_der, _other_pub) = make_rsa();
        let bookkey = [0x5Au8; 16];
        let mut rng = RandCompat(rand::rng());
        let enc_key = pub_key
            .encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &bookkey)
            .unwrap();
        let enc_key_b64 = base64::engine::general_purpose::STANDARD.encode(enc_key);
        build_epub(&input, &bookkey, &enc_key_b64);

        let opts = Options::default();
        // A different key must not silently "succeed".
        assert!(decrypt_epub(&input, &output, UserKey::Rsa(&other_der), &opts).is_err());
    }

    #[test]
    fn decrypt_content_rejects_single_block_without_panic() {
        // A one-block ciphertext decrypts to 16 bytes; after dropping the 16-byte
        // pad block nothing is left, so this must error rather than panic.
        let bookkey = [0u8; 16];
        let ct = [0xABu8; 16];
        assert!(decrypt_content(&bookkey, &ct, false).is_err());
    }

    #[test]
    fn drm_free_epub_reports_already_free() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("plain.epub");
        let output = dir.path().join("out.epub");
        let f = std::fs::File::create(&input).unwrap();
        let mut z = zip::ZipWriter::new(f);
        z.start_file("mimetype", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"application/epub+zip").unwrap();
        z.finish().unwrap();

        let (der, _pub) = make_rsa();
        let outcome =
            decrypt_epub(&input, &output, UserKey::Rsa(&der), &Options::default()).unwrap();
        assert_eq!(outcome, Outcome::AlreadyDrmFree);
    }
}
