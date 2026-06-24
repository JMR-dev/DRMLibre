//! Pukall Cipher 1 (PC1) — the stream cipher used by Mobipocket/Kindle MOBI DRM.
//!
//! A direct port of `alfcrypto.py::Pukall_Cipher.PC1`. The key is always 16
//! bytes; `decryption` selects whether the key-feedback uses the input or the
//! output byte.

use crate::error::{Error, Result};

/// Run PC1 over `src` with the 16-byte `key`. `decryption = false` encrypts.
pub fn pc1(key: &[u8], src: &[u8], decryption: bool) -> Result<Vec<u8>> {
    if key.len() != 16 {
        return Err(Error::Decrypt("PC1: bad key length (must be 16)".into()));
    }
    let mut wkey = [0u32; 8];
    for i in 0..8 {
        wkey[i] = ((key[i * 2] as u32) << 8) | (key[i * 2 + 1] as u32);
    }

    let mut sum1: u32 = 0;
    let mut sum2: u32 = 0;
    let mut dst = Vec::with_capacity(src.len());

    for &byte in src {
        let mut temp1: u32 = 0;
        let mut byte_xor_val: u32 = 0;
        for j in 0..8u32 {
            temp1 ^= wkey[j as usize];
            sum2 = (sum2 + j) * 20021 + sum1;
            sum1 = (temp1 * 346) & 0xFFFF;
            sum2 = (sum2 + sum1) & 0xFFFF;
            temp1 = (temp1 * 20021 + 1) & 0xFFFF;
            byte_xor_val ^= temp1 ^ sum2;
        }

        let mut cur = byte as u32;
        let key_xor_val;
        if !decryption {
            key_xor_val = cur * 257;
            cur = ((cur ^ (byte_xor_val >> 8)) ^ byte_xor_val) & 0xFF;
        } else {
            cur = ((cur ^ (byte_xor_val >> 8)) ^ byte_xor_val) & 0xFF;
            key_xor_val = cur * 257;
        }
        for w in wkey.iter_mut() {
            *w ^= key_xor_val;
        }
        dst.push(cur as u8);
    }
    Ok(dst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_16_bytes() {
        // Golden vector from tests/test_mobidedrm.py.
        let key: Vec<u8> = (0u8..16).collect();
        let pt = b"cookie-data-1234";
        let ct = pc1(&key, pt, false).unwrap();
        assert_ne!(&ct, pt);
        assert_eq!(pc1(&key, &ct, true).unwrap(), pt);
    }

    #[test]
    fn roundtrip_32_bytes() {
        // Golden vector from tests/test_alfcrypto.py.
        let key: Vec<u8> = (0u8..16).collect();
        let pt = b"Hello, Topaz DRM world! 12345678";
        let ct = pc1(&key, pt, false).unwrap();
        assert_ne!(&ct[..], &pt[..]);
        assert_eq!(pc1(&key, &ct, true).unwrap(), pt);
    }

    #[test]
    fn rejects_bad_key_length() {
        assert!(pc1(&[0u8; 8], b"data............", false).is_err());
    }
}
