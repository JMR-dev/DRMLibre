//! Thin, pure-Rust wrappers over the RustCrypto primitives used by the engine.
//!
//! Keeping these in one place keeps the format modules readable and makes the
//! exact parameters (modes, padding, key sizes) easy to audit against the
//! upstream DeDRM Python code.

use aes::Aes128;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use sha2::Digest;

use crate::error::{Error, Result};

/// SHA-1 digest.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = sha1::Sha1::new();
    h.update(data);
    h.finalize().into()
}

/// SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// AES-128-CBC decrypt with **no** padding removal. `data` length must be a
/// multiple of 16. Returns the raw plaintext (callers handle any unpadding).
pub fn aes128_cbc_decrypt_nopad(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 16 || iv.len() != 16 {
        return Err(Error::Decrypt(
            "AES-128-CBC needs a 16-byte key and IV".into(),
        ));
    }
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(Error::Decrypt(
            "AES-128-CBC ciphertext length must be a non-zero multiple of 16".into(),
        ));
    }
    let mut buf = data.to_vec();
    let dec = cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
        .map_err(|_| Error::Decrypt("bad AES key/iv length".into()))?;
    let pt = dec
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|e| Error::Decrypt(format!("AES-CBC decrypt failed: {e}")))?;
    let len = pt.len();
    buf.truncate(len);
    Ok(buf)
}

/// AES-128-CBC encrypt with **no** padding (caller supplies block-aligned data).
/// Used by PassHash generation, which pads manually.
pub fn aes128_cbc_encrypt_nopad(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(Error::Decrypt(
            "AES-128-CBC plaintext length must be a non-zero multiple of 16".into(),
        ));
    }
    let mut buf = data.to_vec();
    let len = buf.len();
    let enc = cbc::Encryptor::<Aes128>::new_from_slices(key, iv)
        .map_err(|_| Error::Decrypt("bad AES key/iv length".into()))?;
    let ct = enc
        .encrypt_padded_mut::<NoPadding>(&mut buf, len)
        .map_err(|e| Error::Decrypt(format!("AES-CBC encrypt failed: {e}")))?;
    Ok(ct.to_vec())
}

/// Strip PKCS#7-style padding by trusting the final byte as the pad length.
///
/// Mirrors `utilities.py::unpad`: it does not verify every pad byte, it simply
/// removes the number of trailing bytes given by the last byte.
pub fn unpad_pkcs7(data: &[u8]) -> Result<Vec<u8>> {
    let pad = *data
        .last()
        .ok_or_else(|| Error::Decrypt("empty plaintext".into()))? as usize;
    if pad == 0 || pad > data.len() {
        return Err(Error::Decrypt("invalid PKCS#7 padding".into()));
    }
    Ok(data[..data.len() - pad].to_vec())
}

/// AES-128-CBC decrypt followed by PKCS#7 unpadding.
pub fn aes128_cbc_decrypt_pkcs7(key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let pt = aes128_cbc_decrypt_nopad(key, iv, data)?;
    unpad_pkcs7(&pt)
}

/// Raw DEFLATE inflate (zlib window bits -15, i.e. no zlib/gzip header), as used
/// by Adobe's `decompress`. Returns `None` if the data isn't raw-deflate.
pub fn raw_inflate(data: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    let mut dec = flate2::read::DeflateDecoder::new(data);
    match dec.read_to_end(&mut out) {
        Ok(_) if !out.is_empty() => Some(out),
        _ => None,
    }
}

/// RSA PKCS#1 v1.5 decryption with a DER-encoded private key.
///
/// Adobe user keys are DER RSA private keys; pycryptodome's `RSA.importKey`
/// accepts either PKCS#1 or PKCS#8, so we try both.
pub fn rsa_pkcs1v15_decrypt(der_key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::{Pkcs1v15Encrypt, RsaPrivateKey};

    let key = RsaPrivateKey::from_pkcs8_der(der_key)
        .or_else(|_| RsaPrivateKey::from_pkcs1_der(der_key))
        .map_err(|e| Error::Decrypt(format!("not a valid RSA DER key: {e}")))?;
    key.decrypt(Pkcs1v15Encrypt, ciphertext)
        .map_err(|e| Error::Decrypt(format!("RSA decrypt failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_known_vector() {
        // SHA1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d
        assert_eq!(
            hex::encode(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            hex::encode(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn unpad_strips_trailing_count() {
        assert_eq!(unpad_pkcs7(&[1, 2, 3, 3, 3, 3]).unwrap(), vec![1, 2, 3]);
        assert!(unpad_pkcs7(&[]).is_err());
        assert!(unpad_pkcs7(&[1, 5]).is_err()); // pad count (5) larger than data
    }

    #[test]
    fn aes_cbc_roundtrip_nopad() {
        use aes::Aes128;
        use cbc::cipher::block_padding::NoPadding;
        use cbc::cipher::{BlockEncryptMut, KeyIvInit};

        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let pt = b"0123456789abcdef0123456789abcdef"; // 32 bytes
        let mut buf = pt.to_vec();
        let ct = cbc::Encryptor::<Aes128>::new_from_slices(&key, &iv)
            .unwrap()
            .encrypt_padded_mut::<NoPadding>(&mut buf, 32)
            .unwrap()
            .to_vec();
        let back = aes128_cbc_decrypt_nopad(&key, &iv, &ct).unwrap();
        assert_eq!(back, pt);
    }
}
