//! File-format / DRM-scheme detection.
//!
//! Mirrors `DeDRM_plugin/standalone/remove_drm.py::determine_file_type`: magic
//! bytes first, then for ZIP containers a content inspection to distinguish
//! Adobe ADEPT, B&N PassHash, and Amazon KFX-ZIP.

use std::io::Read;
use std::path::Path;

use crate::error::{Error, Result};
use crate::xmlutil;

/// A recognized input format. Some variants are recognized only so we can emit
/// a precise "unsupported" message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Adobe ADEPT EPUB (RSA-wrapped book key).
    AdeptEpub,
    /// Barnes & Noble / Adobe PassHash EPUB (AES-wrapped book key).
    AdeptPassHashEpub,
    /// Mobipocket / Kindle MOBI / AZW / AZW3.
    Mobi,
    /// Amazon KFX-ZIP (DRMION-wrapped).
    KfxZip,

    // --- recognized but out of scope for v0.1 ---
    /// Adobe ADEPT PDF.
    Pdf,
    /// Amazon Topaz.
    Topaz,
    /// eReader `.pdb`.
    Pdb,
    /// Readium LCP.
    Lcp,
    /// A ZIP with no DRM we handle.
    Zip,
}

impl Format {
    /// Whether DRMLibre can currently remove DRM from this format.
    pub fn is_supported(self) -> bool {
        matches!(
            self,
            Format::AdeptEpub | Format::AdeptPassHashEpub | Format::Mobi | Format::KfxZip
        )
    }

    /// A short, human-readable name.
    pub fn label(self) -> &'static str {
        match self {
            Format::AdeptEpub => "Adobe ADEPT EPUB",
            Format::AdeptPassHashEpub => "B&N/PassHash EPUB",
            Format::Mobi => "Kindle MOBI/AZW",
            Format::KfxZip => "Kindle KFX-ZIP",
            Format::Pdf => "PDF",
            Format::Topaz => "Kindle Topaz",
            Format::Pdb => "eReader PDB",
            Format::Lcp => "Readium LCP",
            Format::Zip => "ZIP",
        }
    }

    /// Detect the format of the file at `path`.
    pub fn detect(path: &Path) -> Result<Format> {
        let mut head = [0u8; 100];
        let n = {
            let mut f = std::fs::File::open(path)?;
            read_up_to(&mut f, &mut head)?
        };
        let head = &head[..n];

        if head.starts_with(b"PK\x03\x04") {
            // ZIP container: ADEPT, PassHash, KFX-ZIP, LCP, or plain.
            return detect_zip(path);
        }
        if head.starts_with(b"%PDF") {
            return Ok(Format::Pdf);
        }
        let palm = head.get(0x3C..0x3C + 8);
        if palm == Some(b"PNRdPPrs") || palm == Some(b"PDctPPrs") {
            return Ok(Format::Pdb);
        }
        if palm == Some(b"BOOKMOBI") || palm == Some(b"TEXtREAd") {
            return Ok(Format::Mobi);
        }
        if head.starts_with(b"TPZ") {
            return Ok(Format::Topaz);
        }
        Err(Error::unknown_format(path))
    }
}

fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// The `<encryptedKey>` *base64 string* lengths that distinguish ADEPT from
/// PassHash, matching `epubtest.py::encryption` and `ineptepub.py::decryptBook`
/// (which both test the length of the text, not the decoded bytes).
const PASSHASH_KEY_LEN: usize = 64;
const ADEPT_KEY_MIN_LEN: usize = 172;

fn detect_zip(path: &Path) -> Result<Format> {
    let file = std::fs::File::open(path)?;
    let mut zip = zip::ZipArchive::new(file)?;

    let names: Vec<String> = zip.file_names().map(|s| s.to_string()).collect();
    let has = |name: &str| names.iter().any(|n| n == name);

    // Readium LCP: a license file under META-INF.
    if has("META-INF/license.lcpl") {
        return Ok(Format::Lcp);
    }

    // Adobe ADEPT / PassHash EPUB: rights.xml + encryption.xml present, with an
    // <encryptedKey> whose base64 text length tells the two apart.
    if has("META-INF/rights.xml") && has("META-INF/encryption.xml") {
        if let Some(len) = adept_encrypted_key_str_len(&mut zip) {
            if len == PASSHASH_KEY_LEN {
                return Ok(Format::AdeptPassHashEpub);
            }
            if len >= ADEPT_KEY_MIN_LEN {
                return Ok(Format::AdeptEpub);
            }
        }
    }

    // Amazon KFX-ZIP: some member starts with the DRMION magic.
    if zip_has_drmion(&mut zip) {
        return Ok(Format::KfxZip);
    }

    Ok(Format::Zip)
}

/// Read `META-INF/rights.xml` and return the (trimmed) length of the
/// `<encryptedKey>` base64 *text*, if present. Upstream tests the string length,
/// not the decoded byte count.
fn adept_encrypted_key_str_len<R: Read + std::io::Seek>(
    zip: &mut zip::ZipArchive<R>,
) -> Option<usize> {
    let mut xml = Vec::new();
    zip.by_name("META-INF/rights.xml")
        .ok()?
        .read_to_end(&mut xml)
        .ok()?;
    let b64 = xmlutil::first_element_text(&xml, "encryptedKey")?;
    Some(b64.trim().len())
}

const DRMION_MAGIC: &[u8; 8] = b"\xeaDRMION\xee";

fn zip_has_drmion<R: Read + std::io::Seek>(zip: &mut zip::ZipArchive<R>) -> bool {
    for i in 0..zip.len() {
        if let Ok(mut entry) = zip.by_index(i) {
            let mut magic = [0u8; 8];
            if read_up_to(&mut entry, &mut magic).unwrap_or(0) == 8 && &magic == DRMION_MAGIC {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn write_temp(name: &str, bytes: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    /// Build a rights.xml whose `<encryptedKey>` base64 text is exactly
    /// `b64_chars` characters long (must be a multiple of 4).
    fn rights_xml_with_b64_chars(b64_chars: usize) -> Vec<u8> {
        use base64::Engine;
        let bytes = vec![0u8; b64_chars / 4 * 3];
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        assert_eq!(
            b64.len(),
            b64_chars,
            "test helper produced wrong b64 length"
        );
        format!(
            r#"<adept:rights xmlns:adept="http://ns.adobe.com/adept">
                 <adept:licenseToken><adept:encryptedKey>{b64}</adept:encryptedKey></adept:licenseToken>
               </adept:rights>"#
        )
        .into_bytes()
    }

    fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            for (name, data) in entries {
                zip.start_file(*name, opts).unwrap();
                zip.write_all(data).unwrap();
            }
            zip.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn detects_mobi_by_magic() {
        let mut bytes = vec![0u8; 0x3C];
        bytes.extend_from_slice(b"BOOKMOBI");
        bytes.extend_from_slice(&[0u8; 40]);
        let (_d, p) = write_temp("book.azw", &bytes);
        assert_eq!(Format::detect(&p).unwrap(), Format::Mobi);
    }

    #[test]
    fn detects_pdf_and_pdb_and_unknown() {
        let (_d1, pdf) = write_temp("b.pdf", b"%PDF-1.7\n....");
        assert_eq!(Format::detect(&pdf).unwrap(), Format::Pdf);

        let mut pdb = vec![0u8; 0x3C];
        pdb.extend_from_slice(b"PNRdPPrs");
        pdb.extend_from_slice(&[0u8; 40]);
        let (_d2, pdbp) = write_temp("b.pdb", &pdb);
        assert_eq!(Format::detect(&pdbp).unwrap(), Format::Pdb);

        let (_d3, junk) = write_temp("b.bin", b"not a known format at all, really");
        assert!(matches!(
            Format::detect(&junk),
            Err(Error::UnknownFormat(_))
        ));
    }

    #[test]
    fn detects_adept_vs_passhash_epub() {
        let adept = build_zip(&[
            ("mimetype", b"application/epub+zip"),
            (
                "META-INF/rights.xml",
                &rights_xml_with_b64_chars(ADEPT_KEY_MIN_LEN),
            ),
            ("META-INF/encryption.xml", b"<encryption/>"),
        ]);
        let (_d1, p1) = write_temp("adept.epub", &adept);
        assert_eq!(Format::detect(&p1).unwrap(), Format::AdeptEpub);

        let passhash = build_zip(&[
            ("mimetype", b"application/epub+zip"),
            (
                "META-INF/rights.xml",
                &rights_xml_with_b64_chars(PASSHASH_KEY_LEN),
            ),
            ("META-INF/encryption.xml", b"<encryption/>"),
        ]);
        let (_d2, p2) = write_temp("bn.epub", &passhash);
        assert_eq!(Format::detect(&p2).unwrap(), Format::AdeptPassHashEpub);
    }

    #[test]
    fn detects_kfx_zip_and_plain_zip() {
        let mut drmion = DRMION_MAGIC.to_vec();
        drmion.extend_from_slice(b"....payload....");
        let kfx = build_zip(&[("book.kdf", &drmion)]);
        let (_d1, p1) = write_temp("book.kfx-zip", &kfx);
        assert_eq!(Format::detect(&p1).unwrap(), Format::KfxZip);

        let plain = build_zip(&[("hello.txt", b"hi")]);
        let (_d2, p2) = write_temp("plain.zip", &plain);
        assert_eq!(Format::detect(&p2).unwrap(), Format::Zip);
    }
}
