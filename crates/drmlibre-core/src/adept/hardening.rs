//! "Hardened" Adobe ADEPT (RMSDK >= 10) key-encryption-key unwrap.
//!
//! Ported from `ineptepub.py::removeHardening`. Before the RSA step, the
//! base64-decoded `<encryptedKey>` is itself AES-128-CBC encrypted under a KEK
//! derived from `keyType`, with an IV built by XORing three license UUIDs.

use crate::crypto;
use crate::error::{Error, Result};
use crate::xmlutil;

/// Undo the hardening layer, returning the inner (RSA-encrypted) book key bytes.
///
/// `rights_xml` is `META-INF/rights.xml`; `keytype` is the decimal `keyType`
/// attribute string; `keydata` is the base64-decoded `<encryptedKey>`.
pub fn remove_hardening(rights_xml: &[u8], keytype: &str, keydata: &[u8]) -> Result<Vec<u8>> {
    let resource = parse_uuid(&text(rights_xml, "resource")?)?;
    let device = parse_uuid(&text(rights_xml, "device")?)?;
    let fulfillment_text = text(rights_xml, "fulfillment")?;
    // The fulfillment value may carry a suffix; only the leading UUID matters.
    let fulfillment_str: String = fulfillment_text.chars().take(36).collect();
    let fulfillment = parse_uuid(&fulfillment_str)?;

    // KEK IV = resource ^ device ^ fulfillment (big-endian 128-bit values).
    let mut kekiv = [0u8; 16];
    for i in 0..16 {
        kekiv[i] = resource[i] ^ device[i] ^ fulfillment[i];
    }

    // Derive the KEK from just the keyType string.
    let keytype_int: u64 = keytype
        .trim()
        .parse()
        .map_err(|_| Error::Decrypt(format!("invalid keyType {keytype:?}")))?;
    let rem = (keytype_int % 16) as usize;
    let h = crypto::sha256(keytype.as_bytes());
    let mut kek = Vec::with_capacity(16);
    kek.extend_from_slice(&h[2 * rem..16 + rem]);
    kek.extend_from_slice(&h[rem..2 * rem]);
    debug_assert_eq!(kek.len(), 16);

    crypto::aes128_cbc_decrypt_pkcs7(&kek, &kekiv, keydata)
}

fn text(xml: &[u8], name: &str) -> Result<String> {
    xmlutil::first_element_text(xml, name)
        .ok_or_else(|| Error::Decrypt(format!("rights.xml missing <{name}>")))
}

/// Parse a hyphenated UUID string into its 16 big-endian bytes (matching
/// Python's `UUID(...).bytes`).
fn parse_uuid(s: &str) -> Result<[u8; 16]> {
    let hexstr: String = s.chars().filter(|c| *c != '-').collect();
    let bytes =
        hex::decode(hexstr.trim()).map_err(|_| Error::Decrypt(format!("invalid UUID {s:?}")))?;
    if bytes.len() != 16 {
        return Err(Error::Decrypt(format!("UUID {s:?} is not 16 bytes")));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uuid_big_endian() {
        let u = parse_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        assert_eq!(
            u,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
    }
}
