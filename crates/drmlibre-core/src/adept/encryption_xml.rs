//! Parsing and rewriting of `META-INF/encryption.xml`.
//!
//! ADEPT's `encryption.xml` lists each encrypted resource under an
//! `<EncryptedData>` whose `<EncryptionMethod Algorithm>` says how it was
//! encrypted and whose `<CipherReference URI>` names the file. We classify
//! entries (DRM content vs. font obfuscation) and, after DRM removal, rewrite
//! the file to drop the entries we handled — dropping the whole file if nothing
//! remains. Mirrors the bookkeeping in `ineptepub.py::Decryptor`.

use std::collections::HashSet;
use std::io::BufRead;

use quick_xml::events::Event;
use quick_xml::Reader;

use crate::error::{Error, Result};
use crate::xmlutil::{local_eq, local_name};

/// Standard XML-ENC AES-128-CBC: Adobe content, decompress after decrypt.
pub const ALG_AES128_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
/// Adobe AES-128-CBC, but don't decompress (e.g. video).
pub const ALG_AES128_CBC_UNCOMPRESSED: &str =
    "http://ns.adobe.com/adept/xmlenc#aes128-cbc-uncompressed";

/// One `<EncryptedData>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub uri: String,
    pub algorithm: String,
}

impl Entry {
    /// Whether this entry is ADEPT content (vs. font obfuscation / other).
    pub fn is_drm_content(&self) -> bool {
        self.algorithm == ALG_AES128_CBC || self.algorithm == ALG_AES128_CBC_UNCOMPRESSED
    }

    /// Whether decrypted content should be decompressed (raw inflate) afterwards.
    pub fn needs_decompress(&self) -> bool {
        self.algorithm == ALG_AES128_CBC
    }
}

/// Parse all `<EncryptedData>` entries from `encryption.xml`.
pub fn parse_entries(xml: &[u8]) -> Result<Vec<Entry>> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();

    let mut entries = Vec::new();
    let mut in_enc = false;
    let mut cur_uri: Option<String> = None;
    let mut cur_alg: Option<String> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                handle_open(
                    e.name().as_ref(),
                    &e,
                    &mut in_enc,
                    &mut cur_uri,
                    &mut cur_alg,
                )?;
            }
            Ok(Event::Empty(e)) => {
                handle_open(
                    e.name().as_ref(),
                    &e,
                    &mut in_enc,
                    &mut cur_uri,
                    &mut cur_alg,
                )?;
            }
            Ok(Event::End(e)) if in_enc && local_eq(e.name().as_ref(), "EncryptedData") => {
                in_enc = false;
                if let (Some(uri), Some(algorithm)) = (cur_uri.take(), cur_alg.take()) {
                    entries.push(Entry { uri, algorithm });
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(Error::Decrypt(format!("encryption.xml parse error: {e}"))),
            _ => {}
        }
        buf.clear();
    }
    Ok(entries)
}

fn handle_open(
    name: &[u8],
    e: &quick_xml::events::BytesStart,
    in_enc: &mut bool,
    cur_uri: &mut Option<String>,
    cur_alg: &mut Option<String>,
) -> Result<()> {
    if local_eq(name, "EncryptedData") {
        *in_enc = true;
        *cur_uri = None;
        *cur_alg = None;
    } else if *in_enc && local_eq(name, "EncryptionMethod") {
        if let Some(v) = attr_value(e, "Algorithm") {
            *cur_alg = Some(v);
        }
    } else if *in_enc && local_eq(name, "CipherReference") {
        if let Some(v) = attr_value(e, "URI") {
            *cur_uri = Some(v);
        }
    }
    Ok(())
}

fn attr_value(e: &quick_xml::events::BytesStart, local: &str) -> Option<String> {
    for attr in e.attributes().flatten() {
        if local_eq(local_name(attr.key.as_ref()), local) {
            return attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(|v| v.into_owned());
        }
    }
    None
}

/// Rewrite `encryption.xml`, dropping every `<EncryptedData>` whose
/// `CipherReference URI` is in `remove_uris`. Returns `None` if no entries
/// remain (the file should then be omitted entirely).
///
/// Works at the byte level (removing the element's source span) so the kept
/// entries are preserved verbatim.
pub fn rewrite(xml: &[u8], remove_uris: &HashSet<String>) -> Result<Option<Vec<u8>>> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();

    let mut remove_ranges: Vec<(usize, usize)> = Vec::new();
    let mut kept = 0usize;

    let mut in_enc = false;
    let mut enc_start = 0usize;
    let mut cur_uri: Option<String> = None;

    loop {
        let pos_before = reader.buffer_position() as usize;
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) => {
                let name = e.name();
                if local_eq(name.as_ref(), "EncryptedData") {
                    in_enc = true;
                    enc_start = pos_before;
                    cur_uri = None;
                } else if in_enc && local_eq(name.as_ref(), "CipherReference") {
                    cur_uri = attr_value(&e, "URI");
                }
            }
            Ok(Event::End(e)) if in_enc && local_eq(e.name().as_ref(), "EncryptedData") => {
                let pos_after = reader.buffer_position() as usize;
                in_enc = false;
                match &cur_uri {
                    Some(u) if remove_uris.contains(u) => {
                        remove_ranges.push((enc_start, pos_after));
                    }
                    _ => kept += 1,
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(Error::Decrypt(format!("encryption.xml parse error: {e}"))),
            _ => {}
        }
        buf.clear();
    }

    if kept == 0 {
        return Ok(None);
    }

    // Build the output by skipping the removed source spans.
    let mut out = Vec::with_capacity(xml.len());
    let mut cursor = 0usize;
    for (start, end) in remove_ranges {
        if start > cursor {
            out.extend_from_slice(&xml[cursor..start]);
        }
        cursor = end;
    }
    out.extend_from_slice(&xml[cursor..]);
    Ok(Some(out))
}

// Allow `BufRead`-based readers; the slice impl satisfies it.
const _: fn() = || {
    fn _assert<R: BufRead>() {}
    _assert::<&[u8]>();
};

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = br#"<?xml version="1.0"?>
<encryption xmlns="urn:oasis:names:tc:opendocument:xmlns:container" xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
  <enc:EncryptedData>
    <enc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
    <enc:CipherData><enc:CipherReference URI="OEBPS/text.xhtml"/></enc:CipherData>
  </enc:EncryptedData>
  <enc:EncryptedData>
    <enc:EncryptionMethod Algorithm="http://www.idpf.org/2008/embedding"/>
    <enc:CipherData><enc:CipherReference URI="OEBPS/fonts/font.otf"/></enc:CipherData>
  </enc:EncryptedData>
</encryption>"#;

    #[test]
    fn parse_classifies_entries() {
        let entries = parse_entries(SAMPLE).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].uri, "OEBPS/text.xhtml");
        assert!(entries[0].is_drm_content());
        assert!(entries[0].needs_decompress());
        assert_eq!(entries[1].uri, "OEBPS/fonts/font.otf");
        assert!(!entries[1].is_drm_content());
    }

    #[test]
    fn rewrite_drops_drm_keeps_font() {
        let mut remove = HashSet::new();
        remove.insert("OEBPS/text.xhtml".to_string());
        let out = rewrite(SAMPLE, &remove).unwrap().unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(!s.contains("text.xhtml"), "DRM entry should be gone:\n{s}");
        assert!(s.contains("font.otf"), "font entry should remain:\n{s}");
    }

    #[test]
    fn rewrite_drops_file_when_empty() {
        let mut remove = HashSet::new();
        remove.insert("OEBPS/text.xhtml".to_string());
        remove.insert("OEBPS/fonts/font.otf".to_string());
        assert!(rewrite(SAMPLE, &remove).unwrap().is_none());
    }
}
