//! EPUB font de-obfuscation (IETF/IDPF and Adobe algorithms).
//!
//! Ported from `epubfontdecrypt.py`. This is applied *after* ADEPT DRM removal,
//! only when `deobfuscate_fonts` is enabled. Both algorithms XOR a prefix of the
//! font with a key derived from the OPF's identifier; the IETF key is a SHA-1 of
//! the unique identifier, the Adobe key is the raw UUID bytes.

use std::io::{Read, Seek};

use quick_xml::events::Event;
use quick_xml::Reader;

use crate::crypto;
use crate::xmlutil::{local_eq, local_name};

/// Algorithm URI for IETF/IDPF font obfuscation.
pub const ALG_IETF: &str = "http://www.idpf.org/2008/embedding";
/// Algorithm URI for Adobe font obfuscation.
pub const ALG_ADOBE: &str = "http://ns.adobe.com/pdf/enc#RC";

const IETF_OBFUSCATED_LEN: usize = 1040;
const ADOBE_OBFUSCATED_LEN: usize = 1024;

/// Font obfuscation keys derived from the OPF, either of which may be absent.
#[derive(Debug, Default, Clone)]
pub struct FontKeys {
    /// SHA-1 of the cleaned unique identifier (20 bytes).
    pub ietf: Option<[u8; 20]>,
    /// Raw UUID bytes (16 bytes).
    pub adobe: Option<[u8; 16]>,
}

impl FontKeys {
    /// The key for a given obfuscation algorithm URI, if known.
    pub fn key_for<'a>(&'a self, algorithm: &str) -> Option<&'a [u8]> {
        match algorithm {
            ALG_IETF => self.ietf.as_ref().map(|k| k.as_slice()),
            ALG_ADOBE => self.adobe.as_ref().map(|k| k.as_slice()),
            _ => None,
        }
    }
}

/// One `<dc:identifier>` from the OPF metadata.
#[derive(Debug, Default, Clone)]
struct Identifier {
    id: Option<String>,
    scheme: Option<String>,
    text: String,
}

/// Derive the font keys by reading `META-INF/container.xml` and the OPF.
pub fn derive_keys<R: Read + Seek>(zip: &mut zip::ZipArchive<R>) -> FontKeys {
    let opf_path = match opf_path(zip) {
        Some(p) => p,
        None => return FontKeys::default(),
    };
    let opf = match read_zip_entry(zip, &opf_path) {
        Some(b) => b,
        None => return FontKeys::default(),
    };
    let (unique_id, identifiers) = parse_opf(&opf);

    FontKeys {
        ietf: ietf_key(unique_id.as_deref(), &identifiers),
        adobe: adobe_key(&identifiers),
    }
}

fn ietf_key(unique_id: Option<&str>, identifiers: &[Identifier]) -> Option<[u8; 20]> {
    // Match the OPF's unique-identifier id; if none is named, the last
    // identifier wins (mirroring the Python loop).
    let mut chosen: Option<&str> = None;
    for ident in identifiers {
        if unique_id.is_none() || unique_id == ident.id.as_deref() {
            chosen = Some(&ident.text);
        }
    }
    let raw = chosen?;
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
        .collect();
    Some(crypto::sha1(cleaned.as_bytes()))
}

fn adobe_key(identifiers: &[Identifier]) -> Option<[u8; 16]> {
    let mut uid: Option<String> = None;
    for ident in identifiers {
        if ident.scheme.as_deref() == Some("UUID") {
            uid = Some(strip_urn_uuid(&ident.text));
            break;
        }
        if ident.text.starts_with("urn:uuid:") {
            uid = Some(ident.text[9..].to_string());
            break;
        }
    }
    let uid = uid?;
    let uid: String = uid
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n' | '-'))
        .collect();
    if uid.len() < 16 || !uid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let doubled = format!("{uid}{uid}");
    let bytes = hex::decode(&doubled[..32]).ok()?;
    let mut key = [0u8; 16];
    key.copy_from_slice(&bytes);
    Some(key)
}

fn strip_urn_uuid(text: &str) -> String {
    text.strip_prefix("urn:uuid:").unwrap_or(text).to_string()
}

/// De-obfuscate one font file. `algorithm` selects the prefix length; `key` is
/// the matching key from [`FontKeys`].
pub fn deobfuscate(algorithm: &str, key: &[u8], data: &[u8]) -> Vec<u8> {
    let prefix = if algorithm == ALG_ADOBE {
        ADOBE_OBFUSCATED_LEN
    } else {
        IETF_OBFUSCATED_LEN
    };
    // Speculatively raw-inflate (rare double-compression); usually a no-op.
    let (mut data, was_decomp) = match crypto::raw_inflate(data) {
        Some(d) => (d, true),
        None => (data.to_vec(), false),
    };

    let n = data.len().min(prefix);
    for (i, b) in data[..n].iter_mut().enumerate() {
        *b ^= key[i % key.len()];
    }

    if !was_decomp {
        if let Some(d) = crypto::raw_inflate(&data) {
            data = d;
        }
    }
    data
}

fn opf_path<R: Read + Seek>(zip: &mut zip::ZipArchive<R>) -> Option<String> {
    let xml = read_zip_entry(zip, "META-INF/container.xml")?;
    first_attr(&xml, "rootfile", "full-path")
}

fn read_zip_entry<R: Read + Seek>(zip: &mut zip::ZipArchive<R>, name: &str) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    zip.by_name(name).ok()?.read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// First `attr` value on the first element whose local name is `local`.
fn first_attr(xml: &[u8], local: &str, attr: &str) -> Option<String> {
    let mut reader = Reader::from_reader(xml);
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) | Ok(Event::Empty(e)) if local_eq(e.name().as_ref(), local) => {
                return attr_value(&e, attr);
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }
}

/// Parse the OPF, returning `(package@unique-identifier, [dc:identifier...])`.
fn parse_opf(xml: &[u8]) -> (Option<String>, Vec<Identifier>) {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();

    let mut unique_id = None;
    let mut identifiers = Vec::new();
    let mut cur: Option<Identifier> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = e.name();
                if local_eq(name.as_ref(), "package") {
                    unique_id = attr_value(&e, "unique-identifier");
                } else if local_eq(name.as_ref(), "identifier") {
                    cur = Some(Identifier {
                        id: attr_value(&e, "id"),
                        scheme: attr_value(&e, "scheme"),
                        text: String::new(),
                    });
                }
            }
            Ok(Event::Empty(e)) => {
                let name = e.name();
                if local_eq(name.as_ref(), "package") {
                    unique_id = attr_value(&e, "unique-identifier");
                } else if local_eq(name.as_ref(), "identifier") {
                    identifiers.push(Identifier {
                        id: attr_value(&e, "id"),
                        scheme: attr_value(&e, "scheme"),
                        text: String::new(),
                    });
                }
            }
            Ok(Event::Text(t)) => {
                if let Some(ident) = cur.as_mut() {
                    if let Ok(s) = t.xml10_content() {
                        ident.text.push_str(&s);
                    }
                }
            }
            Ok(Event::End(e)) if local_eq(e.name().as_ref(), "identifier") => {
                if let Some(ident) = cur.take() {
                    identifiers.push(ident);
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    (unique_id, identifiers)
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

#[cfg(test)]
mod tests {
    use super::*;

    const OPF: &[u8] = br#"<?xml version="1.0"?>
<package xmlns="http://www.idpf.org/2007/opf" unique-identifier="bookid">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:opf="http://www.idpf.org/2007/opf">
    <dc:identifier id="bookid">urn:uuid:12345678-1234-5678-1234-567812345678</dc:identifier>
    <dc:identifier opf:scheme="UUID">urn:uuid:00112233-4455-6677-8899-aabbccddeeff</dc:identifier>
  </metadata>
</package>"#;

    #[test]
    fn ietf_key_uses_unique_identifier() {
        let (uid, ids) = parse_opf(OPF);
        assert_eq!(uid.as_deref(), Some("bookid"));
        let key = ietf_key(uid.as_deref(), &ids).unwrap();
        // SHA1 of the bookid identifier text (with urn:uuid: prefix kept).
        let expected = crypto::sha1(b"urn:uuid:12345678-1234-5678-1234-567812345678");
        assert_eq!(key, expected);
    }

    #[test]
    fn adobe_key_from_uuid_scheme() {
        let (_uid, ids) = parse_opf(OPF);
        let key = adobe_key(&ids).unwrap();
        // First identifier has urn:uuid: prefix and is hit first in the loop.
        assert_eq!(
            key,
            [
                0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x12, 0x34,
                0x56, 0x78
            ]
        );
    }

    #[test]
    fn deobfuscate_xors_prefix_only() {
        let key = [0xFFu8; 20];
        let mut data = vec![0u8; 2000];
        data[0] = 0x0F;
        data[1039] = 0x0F;
        data[1040] = 0x0F; // beyond the IETF window, must stay unchanged
        let out = deobfuscate(ALG_IETF, &key, &data);
        assert_eq!(out[0], 0x0F ^ 0xFF);
        assert_eq!(out[1039], 0x0F ^ 0xFF);
        assert_eq!(out[1040], 0x0F); // untouched
    }
}
