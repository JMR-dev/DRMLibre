//! Windows Adobe ADEPT key extraction — port of `adobekey.py` (Windows path).
//!
//! The device key is stored DPAPI-encrypted in the registry; decrypting it
//! requires a byte-exact "entropy" built from the system volume serial number,
//! the CPU vendor string and signature (CPUID), and the ADE username. The
//! recovered key-encryption-key then AES-128-CBC decrypts each per-credential
//! `privateLicenseKey`, whose tail (after a 26-byte prefix) is the DER RSA key.

use base64::Engine;
use winreg::enums::HKEY_CURRENT_USER;
use winreg::RegKey;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};
use windows::Win32::Storage::FileSystem::GetVolumeInformationW;

use super::ExtractedKeys;
use crate::crypto;
use crate::error::{Error, Result};

const DEVICE_KEY_PATH: &str = r"Software\Adobe\Adept\Device";
const ACTIVATION_PATH: &str = r"Software\Adobe\Adept\Activation";

pub fn adobe_keys() -> Result<ExtractedKeys> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let device = hkcu
        .open_subkey(DEVICE_KEY_PATH)
        .map_err(|_| Error::Decrypt("Adobe Digital Editions is not activated".into()))?;

    let encrypted_device_key = device
        .get_raw_value("key")
        .map_err(|_| Error::Decrypt("ADE device key not found in registry".into()))?
        .bytes;

    let entropy = build_entropy(&device);
    let keykey = crypt_unprotect(&encrypted_device_key, &entropy)?;

    let activation = hkcu
        .open_subkey(ACTIVATION_PATH)
        .map_err(|_| Error::Decrypt("could not locate ADE activation".into()))?;

    let mut adept = Vec::new();
    let mut i = 0u32;
    loop {
        let parent = match activation.open_subkey(format!("{i:04}")) {
            Ok(k) => k,
            Err(_) => break, // no more credentials
        };
        i += 1;

        let ktype: String = parent.get_value("").unwrap_or_default();
        if ktype != "credentials" {
            continue;
        }

        let mut uuid_name = String::new();
        let mut found: Option<Vec<u8>> = None;
        for j in 0..16 {
            let sub = match parent.open_subkey(format!("{j:04}")) {
                Ok(k) => k,
                Err(_) => break,
            };
            let stype: String = sub.get_value("").unwrap_or_default();
            match stype.as_str() {
                "user" => {
                    if let Ok(v) = sub.get_value::<String, _>("value") {
                        // Strip the "urn:uuid:" prefix (9 chars).
                        uuid_name.push_str(v.get(9..).unwrap_or(""));
                        uuid_name.push('_');
                    }
                }
                "username" => {
                    if let Ok(m) = sub.get_value::<String, _>("method") {
                        uuid_name.push_str(&m);
                        uuid_name.push('_');
                    }
                    if let Ok(v) = sub.get_value::<String, _>("value") {
                        uuid_name.push_str(&v);
                        uuid_name.push('_');
                    }
                }
                "privateLicenseKey" => {
                    let v: String = sub
                        .get_value("value")
                        .map_err(|_| Error::Decrypt("privateLicenseKey has no value".into()))?;
                    let enc = base64::engine::general_purpose::STANDARD
                        .decode(v.trim())
                        .map_err(|e| Error::Decrypt(format!("bad privateLicenseKey: {e}")))?;
                    let dec = crypto::aes128_cbc_decrypt_pkcs7(&keykey, &[0u8; 16], &enc)?;
                    if dec.len() <= 26 {
                        return Err(Error::Decrypt("decrypted user key too short".into()));
                    }
                    found = Some(dec[26..].to_vec());
                }
                _ => {}
            }
        }

        if let Some(key) = found {
            let name = if uuid_name.is_empty() {
                "Unknown".to_string()
            } else {
                uuid_name.trim_end_matches('_').to_string()
            };
            adept.push((name, key));
        }
    }

    if adept.is_empty() {
        return Err(Error::Decrypt(
            "could not locate any ADE privateLicenseKey".into(),
        ));
    }
    tracing::info!("extracted {} Adobe key(s) from local ADE", adept.len());
    Ok(ExtractedKeys {
        adept,
        passhash: Vec::new(),
    })
}

/// Build the 32-byte DPAPI entropy: `serial(4 BE) | vendor(12) | signature(3) |
/// user(13)`, matching `struct.pack(">I12s3s13s", ...)` in adobekey.py.
fn build_entropy(device: &RegKey) -> Vec<u8> {
    let mut e = Vec::with_capacity(32);
    e.extend_from_slice(&volume_serial().to_be_bytes());
    e.extend_from_slice(&cpuid_vendor());
    e.extend_from_slice(&cpuid_signature());
    e.extend_from_slice(&fixed_len(&username(device), 13));
    e
}

fn fixed_len(s: &[u8], n: usize) -> Vec<u8> {
    let mut v = s.to_vec();
    v.truncate(n);
    v.resize(n, 0);
    v
}

/// CPUID leaf 0 vendor bytes: EBX | EDX | ECX, each little-endian.
fn cpuid_vendor() -> [u8; 12] {
    let r = core::arch::x86_64::__cpuid(0);
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&r.ebx.to_le_bytes());
    out[4..8].copy_from_slice(&r.edx.to_le_bytes());
    out[8..12].copy_from_slice(&r.ecx.to_le_bytes());
    out
}

/// CPUID leaf 1 signature: the low 3 bytes of EAX, big-endian
/// (`pack(">I", eax)[1:]`).
fn cpuid_signature() -> [u8; 3] {
    let eax = core::arch::x86_64::__cpuid(1).eax;
    [(eax >> 16) as u8, (eax >> 8) as u8, eax as u8]
}

/// Volume serial number of the system drive root.
fn volume_serial() -> u32 {
    let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let root: Vec<u16> = format!("{drive}\\")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut serial: u32 = 0;
    unsafe {
        let _ = GetVolumeInformationW(
            PCWSTR(root.as_ptr()),
            None,
            Some(&mut serial),
            None,
            None,
            None,
        );
    }
    serial
}

/// The ADE username: the registry `username` value ADE stored (preferred, since
/// that is what it encrypted with), else the OS username. Encoded as the low
/// byte of each UTF-16 code unit (the `[::2]` of utf-16-le).
fn username(device: &RegKey) -> Vec<u8> {
    if let Ok(s) = device.get_value::<String, _>("username") {
        return utf16_low_bytes(&s);
    }
    if let Ok(s) = std::env::var("USERNAME") {
        return utf16_low_bytes(&s);
    }
    Vec::new()
}

fn utf16_low_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().map(|u| (u & 0xFF) as u8).collect()
}

/// DPAPI `CryptUnprotectData` with the given optional entropy.
fn crypt_unprotect(data: &[u8], entropy: &[u8]) -> Result<Vec<u8>> {
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let ent_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(&in_blob, None, Some(&ent_blob), None, None, 0, &mut out).map_err(
            |e| {
                Error::Decrypt(format!(
                    "DPAPI CryptUnprotectData failed (entropy mismatch?): {e}"
                ))
            },
        )?;
        let result = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(out.pbData as *mut core::ffi::c_void)));
        Ok(result)
    }
}
