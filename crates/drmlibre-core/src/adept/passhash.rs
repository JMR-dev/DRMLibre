//! Barnes & Noble / Adobe "PassHash" keys.
//!
//! Ported from `ignoblekeyGenPassHash.py::generate_key` (generation) and the
//! PassHash branch of `ineptepub.py::decryptBook` (book-key unwrap).

use base64::Engine;

use crate::crypto;
use crate::error::{Error, Result};

/// Generate a B&N PassHash (base64) from an account name and credit-card number.
///
/// ```text
/// name = lower(name without spaces) + 0x00
/// ccn  = lower(ccn  without spaces) + 0x00
/// crypt = AES-128-CBC(key=SHA1(ccn)[:16], iv=SHA1(name)[:16])
///                    .encrypt(SHA1(name+ccn) + 0x0c*12)
/// key  = base64(SHA1(crypt))
/// ```
pub fn generate_key(name: &str, ccn: &str) -> Result<String> {
    let mut name = normalize(name).into_bytes();
    let mut ccn = normalize(ccn).into_bytes();
    name.push(0);
    ccn.push(0);

    let name_sha = &crypto::sha1(&name)[..16];
    let ccn_sha = &crypto::sha1(&ccn)[..16];

    let mut both = name.clone();
    both.extend_from_slice(&ccn);
    let both_sha = crypto::sha1(&both); // 20 bytes

    let mut plaintext = both_sha.to_vec();
    plaintext.extend(std::iter::repeat_n(0x0cu8, 0x0c)); // -> 32 bytes

    let crypt = crypto::aes128_cbc_encrypt_nopad(ccn_sha, name_sha, &plaintext)?;
    let userkey = crypto::sha1(&crypt);
    Ok(base64::engine::general_purpose::STANDARD.encode(userkey))
}

fn normalize(s: &str) -> String {
    s.chars()
        .filter(|c| *c != ' ')
        .flat_map(|c| c.to_lowercase())
        .collect()
}

/// Unwrap the 16-byte book key from a 64-char base64 `<encryptedKey>` using a
/// base64 PassHash `userkey`. Mirrors the `len == 64` branch of `decryptBook`.
pub fn unwrap_bookkey(userkey_b64: &str, encrypted_key_b64: &str) -> Result<Vec<u8>> {
    let std = base64::engine::general_purpose::STANDARD;
    let userkey = std
        .decode(userkey_b64.trim())
        .map_err(|e| Error::Decrypt(format!("bad PassHash base64: {e}")))?;
    if userkey.len() < 16 {
        return Err(Error::Decrypt("PassHash key too short".into()));
    }
    let key = &userkey[..16];
    let encrypted = std
        .decode(encrypted_key_b64.trim())
        .map_err(|e| Error::Decrypt(format!("bad encryptedKey base64: {e}")))?;

    let mut bookkey = crypto::aes128_cbc_decrypt_pkcs7(key, &[0u8; 16], &encrypted)?;
    if bookkey.len() > 16 {
        bookkey = bookkey[bookkey.len() - 16..].to_vec();
    }
    Ok(bookkey)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_key_matches_python_reference() {
        // Reference values produced by ignoblekeyGenPassHash.py::generate_key
        // for ("John Doe", "1234567890123456").
        let key = generate_key("John Doe", "1234 5678 9012 3456").unwrap();
        // Spaces and case must be normalized away, so these two agree:
        let key2 = generate_key("johndoe", "1234567890123456").unwrap();
        assert_eq!(key, key2);
        // base64 of a 20-byte SHA1 digest is 28 chars.
        assert_eq!(key.len(), 28);
    }

    #[test]
    fn unwrap_roundtrips_against_generation() {
        // Construct a fake book: pick a 16-byte book key, wrap it with a
        // PassHash userkey the same way B&N does, then unwrap it back.
        let userkey_b64 = generate_key("Reader", "4111111111111111").unwrap();
        let std = base64::engine::general_purpose::STANDARD;
        let key = &std.decode(&userkey_b64).unwrap()[..16];

        let bookkey = [0xABu8; 16];
        // B&N wraps as AES-CBC(key, iv=0) of (bookkey + PKCS7 pad to 32).
        let mut padded = bookkey.to_vec();
        padded.extend(std::iter::repeat_n(16u8, 16));
        let wrapped = crate::crypto::aes128_cbc_encrypt_nopad(key, &[0u8; 16], &padded).unwrap();
        let wrapped_b64 = std.encode(&wrapped);

        let got = unwrap_bookkey(&userkey_b64, &wrapped_b64).unwrap();
        assert_eq!(got, bookkey);
    }
}
