//! Mobipocket / Kindle MOBI / AZW / AZW3 decryption.
//!
//! Ported from `mobidedrm.py`. A MOBI file is a Palm database; section 0 holds
//! the MOBI header, EXTH metadata and the DRM records. Type-2 DRM derives a
//! per-book key from a PID; type-1 uses a fixed key vector. Text records are
//! decrypted with PC1, preserving any trailing (non-encrypted) data bytes.

use std::collections::HashMap;

use crate::error::{Error, Result};
use crate::kindle::pc1::pc1;

const KEYVEC1: [u8; 16] = [
    0x72, 0x38, 0x33, 0xb0, 0xb4, 0xf2, 0xe3, 0xca, 0xdf, 0x09, 0x01, 0xd6, 0xe2, 0xe0, 0x3f, 0x96,
];
const T1_KEYVEC: &[u8; 16] = b"QDCVEPMU675RUBSZ";

/// A parsed MOBI book held in memory; `data` is patched in place during
/// processing.
pub struct MobiBook {
    data: Vec<u8>,
    section_offsets: Vec<usize>,
    magic: [u8; 8],
    sec0: usize,
    records: usize,
    compression: u16,
    mobi_length: usize,
    mobi_version: i64,
    extra_data_flags: u16,
    meta: HashMap<u32, Vec<u8>>,
}

impl MobiBook {
    /// Parse a MOBI file from disk.
    pub fn load(path: &std::path::Path) -> Result<MobiBook> {
        let data = std::fs::read(path)?;
        MobiBook::from_bytes(data)
    }

    fn from_bytes(data: Vec<u8>) -> Result<MobiBook> {
        if data.len() < 78 {
            return Err(Error::Decrypt("file too small to be a MOBI".into()));
        }
        let magic_slice = &data[0x3C..0x44];
        if magic_slice != b"BOOKMOBI" && magic_slice != b"TEXtREAd" {
            return Err(Error::Decrypt("not a MOBI/PalmDoc file".into()));
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(magic_slice);

        let num_sections = be_u16(&data, 76)? as usize;
        let mut section_offsets = Vec::with_capacity(num_sections);
        for i in 0..num_sections {
            section_offsets.push(be_u32(&data, 78 + i * 8)? as usize);
        }
        if section_offsets.is_empty() {
            return Err(Error::Decrypt("MOBI has no sections".into()));
        }

        let sec0 = section_offsets[0];
        let compression = be_u16(&data, sec0)?;
        let records = be_u16(&data, sec0 + 8)? as usize;

        let mut book = MobiBook {
            data,
            section_offsets,
            magic,
            sec0,
            records,
            compression,
            mobi_length: 0,
            mobi_version: -1,
            extra_data_flags: 0,
            meta: HashMap::new(),
        };

        if &book.magic == b"TEXtREAd" {
            return Ok(book); // PalmDoc: no MOBI header
        }

        book.mobi_length = be_u32(&book.data, sec0 + 0x14)? as usize;
        book.mobi_version = be_u32(&book.data, sec0 + 0x68)? as i64;
        if book.mobi_length >= 0xE4 && book.mobi_version >= 5 {
            book.extra_data_flags = be_u16(&book.data, sec0 + 0xF2)?;
        }
        if book.compression != 17480 {
            // PalmDoc compression encrypts multibyte trailing data, so leave it.
            book.extra_data_flags &= 0xFFFE;
        }

        book.parse_and_patch_exth()?;
        Ok(book)
    }

    fn section_bounds(&self, i: usize) -> (usize, usize) {
        let start = self.section_offsets[i];
        let end = if i + 1 < self.section_offsets.len() {
            self.section_offsets[i + 1]
        } else {
            self.data.len()
        };
        (start, end)
    }

    /// Parse EXTH metadata into `meta` and apply the in-place header patches
    /// (clipping limit, text-to-speech, rental flags, watermark) that mobidedrm
    /// always performs.
    fn parse_and_patch_exth(&mut self) -> Result<()> {
        let exth_flag = be_u32(&self.data, self.sec0 + 0x80)?;
        if exth_flag & 0x40 == 0 {
            return Ok(());
        }
        let exth_start = self.sec0 + 16 + self.mobi_length;
        if exth_start + 12 > self.data.len() || &self.data[exth_start..exth_start + 4] != b"EXTH" {
            return Ok(());
        }
        let nitems = be_u32(&self.data, exth_start + 8)? as usize;
        let mut pos = 12usize; // offset within the EXTH block
        let mut patches: Vec<(usize, Vec<u8>)> = Vec::new();

        for _ in 0..nitems {
            let rec = exth_start + pos;
            if rec + 8 > self.data.len() {
                break;
            }
            let rtype = be_u32(&self.data, rec)?;
            let size = be_u32(&self.data, rec + 4)? as usize;
            if size < 8 || rec + size > self.data.len() {
                break;
            }
            let content = self.data[rec + 8..rec + size].to_vec();
            // The content patch target, in absolute file coordinates.
            let target = rec + 8;
            match (rtype, size) {
                (401, 9) => patches.push((target, vec![0x64])), // clipping limit 100%
                (404, 9) => patches.push((target, vec![0x00])), // enable TTS
                (405, 9) => patches.push((target, vec![0x00])), // clear rented flag
                (406, 16) => patches.push((target, vec![0x00; 8])), // clear rental due date
                (208, _) => patches.push((target, vec![0x00; size - 8])), // strip watermark
                _ => {}
            }
            self.meta.insert(rtype, content);
            pos += size;
        }

        for (off, bytes) in patches {
            self.patch(off, &bytes);
        }
        Ok(())
    }

    fn patch(&mut self, off: usize, bytes: &[u8]) {
        if off + bytes.len() <= self.data.len() {
            self.data[off..off + bytes.len()].copy_from_slice(bytes);
        }
    }

    /// `(rec209, token)` used for serial-based PID derivation.
    pub fn pid_meta_info(&self) -> (Vec<u8>, Vec<u8>) {
        let mut token = Vec::new();
        let rec209 = match self.meta.get(&209) {
            Some(d) => d.clone(),
            None => return (Vec::new(), token),
        };
        let mut i = 0;
        while i + 5 <= rec209.len() {
            let val = u32::from_be_bytes(rec209[i + 1..i + 5].try_into().unwrap());
            if let Some(sval) = self.meta.get(&val) {
                token.extend_from_slice(sval);
            }
            i += 5;
        }
        (rec209, token)
    }

    /// Decrypt the book using `pidlist`, returning the DRM-free bytes.
    pub fn process(mut self, pidlist: &[String]) -> Result<Vec<u8>> {
        let crypto_type = be_u16(&self.data, self.sec0 + 0xC)?;
        if crypto_type == 0 {
            // Already DRM-free; return the (header-patched) data unchanged.
            return Ok(self.data);
        }
        if crypto_type != 1 && crypto_type != 2 {
            return Err(Error::Decrypt(format!(
                "unknown Mobipocket encryption type {crypto_type}"
            )));
        }

        // Guard the section table against a corrupt header before we index it:
        // we need at least sections 0 and 1, and every text record (1..=records)
        // must have a corresponding section.
        if self.section_offsets.len() < 2 {
            return Err(Error::Decrypt(
                "MOBI has too few sections to decrypt".into(),
            ));
        }
        if self.records >= self.section_offsets.len() {
            return Err(Error::Decrypt(
                "MOBI record count exceeds section count (corrupt)".into(),
            ));
        }

        // Normalize the supplied PIDs to 8-character form (mobidedrm goodpids).
        let goodpids = normalize_pids(pidlist);

        let found_key: Vec<u8> = if crypto_type == 1 {
            let bookkey_data = self.type1_key_data()?;
            pc1(T1_KEYVEC, &bookkey_data, true)?
        } else {
            let drm_ptr = be_u32(&self.data, self.sec0 + 0xA8)? as usize;
            let drm_count = be_u32(&self.data, self.sec0 + 0xAC)?;
            let drm_size = be_u32(&self.data, self.sec0 + 0xB0)? as usize;
            if drm_count == 0 {
                return Err(Error::Decrypt(
                    "encryption not initialised (open in Mobipocket Reader first)".into(),
                ));
            }
            let start = self.sec0 + drm_ptr;
            let drm_block = self
                .data
                .get(start..start + drm_size)
                .ok_or_else(truncated)?
                .to_vec();
            let key = parse_drm(&drm_block, drm_count as usize, &goodpids)?;
            let key = match key {
                Some(k) => k,
                None => {
                    tracing::debug!("no key found in {} PIDs tried", goodpids.len());
                    return Err(Error::NoValidKey("Kindle", String::new()));
                }
            };
            // Strip the DRM records and pointers.
            self.patch(start, &vec![0u8; drm_size]);
            let mut killed = vec![0xFFu8; 4];
            killed.extend_from_slice(&[0u8; 12]);
            self.patch(self.sec0 + 0xA8, &killed);
            key
        };

        // Clear the crypto type.
        self.patch(self.sec0 + 0xC, &[0u8, 0u8]);

        // Reassemble: everything up to section 1, then decrypted text records,
        // then any trailing sections unchanged.
        let sec1 = self.section_offsets[1];
        let mut out = Vec::with_capacity(self.data.len());
        out.extend_from_slice(&self.data[..sec1]);

        for i in 1..=self.records {
            let (start, end) = self.section_bounds(i);
            let sec = &self.data[start..end];
            let extra = trailing_size(sec, self.extra_data_flags).min(sec.len());
            let body = &sec[..sec.len() - extra];
            out.extend_from_slice(&pc1(&found_key, body, true)?);
            if extra > 0 {
                out.extend_from_slice(&sec[sec.len() - extra..]);
            }
        }

        if self.section_offsets.len() > self.records + 1 {
            let tail = self.section_offsets[self.records + 1];
            out.extend_from_slice(&self.data[tail..]);
        }
        Ok(out)
    }

    fn type1_key_data(&self) -> Result<Vec<u8>> {
        let off = if &self.magic == b"TEXtREAd" {
            self.sec0 + 0x0E
        } else if self.mobi_version < 0 {
            self.sec0 + 0x90
        } else {
            self.sec0 + self.mobi_length + 16
        };
        self.data
            .get(off..off + 16)
            .map(|s| s.to_vec())
            .ok_or_else(truncated)
    }
}

/// Reduce 10-char PIDs to their 8-char base (verifying nothing), and keep 8-char
/// PIDs as-is. Mirrors mobidedrm's `goodpids`.
fn normalize_pids(pidlist: &[String]) -> Vec<String> {
    let mut good = Vec::new();
    for pid in pidlist {
        // Count/slice by characters, not bytes: a non-ASCII --pid must not panic.
        match pid.chars().count() {
            10 => good.push(pid.chars().take(8).collect()), // drop the 2-char checksum
            8 => good.push(pid.clone()),
            _ => tracing::debug!("ignoring PID {pid} with wrong length"),
        }
    }
    good
}

/// Try each PID against the DRM records; return the 16-byte book key if found.
fn parse_drm(data: &[u8], count: usize, pidlist: &[String]) -> Result<Option<Vec<u8>>> {
    for pid in pidlist {
        let mut bigpid = pid.as_bytes().to_vec();
        bigpid.resize(16, 0);
        let temp_key = pc1(&KEYVEC1, &bigpid, false)?;
        if let Some(key) = scan_records(data, count, &temp_key, true)? {
            return Ok(Some(key));
        }
    }
    // Default PID "00000000": use keyvec1 directly, without the flags check.
    scan_records(data, count, &KEYVEC1, false)
}

fn scan_records(
    data: &[u8],
    count: usize,
    temp_key: &[u8],
    require_flag: bool,
) -> Result<Option<Vec<u8>>> {
    let temp_key_sum = (temp_key.iter().map(|&b| b as u32).sum::<u32>() & 0xFF) as u8;
    for i in 0..count {
        let rec = data.get(i * 0x30..i * 0x30 + 0x30).ok_or_else(truncated)?;
        let verification = u32::from_be_bytes(rec[0..4].try_into().unwrap());
        let cksum = rec[12];
        if cksum != temp_key_sum {
            continue;
        }
        let cookie = pc1(temp_key, &rec[16..48], true)?;
        let ver = u32::from_be_bytes(cookie[0..4].try_into().unwrap());
        let flags = u32::from_be_bytes(cookie[4..8].try_into().unwrap());
        let finalkey = cookie[8..24].to_vec();
        if verification == ver && (!require_flag || (flags & 0x1F) == 1) {
            return Ok(Some(finalkey));
        }
    }
    Ok(None)
}

/// Size of the trailing (non-encrypted) data entries at the end of a record.
/// Ported from `mobidedrm.py::getSizeOfTrailingDataEntries`.
fn trailing_size(ptr: &[u8], flags: u16) -> usize {
    fn entry(ptr: &[u8], mut size: usize) -> usize {
        let mut bitpos = 0;
        let mut result = 0usize;
        if size == 0 {
            return 0;
        }
        loop {
            let v = ptr[size - 1];
            result |= ((v & 0x7F) as usize) << bitpos;
            bitpos += 7;
            size -= 1;
            if v & 0x80 != 0 || bitpos >= 28 || size == 0 {
                return result;
            }
        }
    }

    let mut num = 0usize;
    let mut testflags = flags >> 1;
    while testflags != 0 {
        if testflags & 1 != 0 {
            // `num` may already exceed the record on corrupt input; saturate so
            // the size param can't underflow.
            num += entry(ptr, ptr.len().saturating_sub(num));
        }
        testflags >>= 1;
    }
    if flags & 1 != 0 {
        if let Some(&b) = ptr.len().checked_sub(num + 1).and_then(|i| ptr.get(i)) {
            num += (b & 0x3) as usize + 1;
        }
    }
    num
}

fn be_u16(data: &[u8], off: usize) -> Result<u16> {
    let b = data.get(off..off + 2).ok_or_else(truncated)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

fn be_u32(data: &[u8], off: usize) -> Result<u32> {
    let b = data.get(off..off + 4).ok_or_else(truncated)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn truncated() -> Error {
    Error::Decrypt("truncated MOBI data".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailing_size_vectors() {
        // Golden vectors from tests/test_mobidedrm.py.
        let buf = b"XXXX\x82";
        assert_eq!(trailing_size(buf, 0b10), 2);
        assert_eq!(trailing_size(buf, 0), 0);
        assert_eq!(trailing_size(b"ABCDE", 1), 2);
    }

    #[test]
    fn normalize_pids_handles_lengths() {
        let pids = vec![
            "12345678EL".to_string(),
            "ABCDEFGH".to_string(),
            "short".to_string(),
        ];
        assert_eq!(normalize_pids(&pids), vec!["12345678", "ABCDEFGH"]);
    }

    /// Build a minimal, valid type-2 encrypted MOBI whose single text record
    /// decrypts (with `pid`) to `plaintext`.
    fn build_encrypted_mobi(bookkey: &[u8; 16], pid: &str, plaintext: &[u8]) -> Vec<u8> {
        // Device key derived from the PID, and the matching checksum byte.
        let mut bigpid = pid.as_bytes().to_vec();
        bigpid.resize(16, 0);
        let temp_key = pc1(&KEYVEC1, &bigpid, false).unwrap();
        let temp_key_sum = (temp_key.iter().map(|&b| b as u32).sum::<u32>() & 0xFF) as u8;

        // Cookie plaintext: ver, flags(=1), finalkey(bookkey), expiry, expiry2.
        let verification = 0x1234_5678u32;
        let mut cookie_pt = Vec::new();
        cookie_pt.extend_from_slice(&verification.to_be_bytes());
        cookie_pt.extend_from_slice(&1u32.to_be_bytes());
        cookie_pt.extend_from_slice(bookkey);
        cookie_pt.extend_from_slice(&0u32.to_be_bytes());
        cookie_pt.extend_from_slice(&0u32.to_be_bytes());
        let cookie_ct = pc1(&temp_key, &cookie_pt, false).unwrap();

        // DRM record (0x30): verification, size, type, cksum, xxx, cookie.
        let mut rec = Vec::new();
        rec.extend_from_slice(&verification.to_be_bytes());
        rec.extend_from_slice(&0x30u32.to_be_bytes());
        rec.extend_from_slice(&0u32.to_be_bytes());
        rec.push(temp_key_sum);
        rec.extend_from_slice(&[0, 0, 0]);
        rec.extend_from_slice(&cookie_ct);
        assert_eq!(rec.len(), 0x30);

        // Section 0 (0x120 bytes), with the MOBI header fields and DRM info.
        let mut sec0 = vec![0u8; 0x120];
        sec0[0..2].copy_from_slice(&1u16.to_be_bytes()); // compression: none
        sec0[8..10].copy_from_slice(&1u16.to_be_bytes()); // records: 1
        sec0[0xC..0xE].copy_from_slice(&2u16.to_be_bytes()); // crypto type: 2
        sec0[0x14..0x18].copy_from_slice(&0xC8u32.to_be_bytes()); // mobi_length (<0xE4)
        sec0[0x68..0x6C].copy_from_slice(&6u32.to_be_bytes()); // mobi_version
        sec0[0xA8..0xAC].copy_from_slice(&0xE0u32.to_be_bytes()); // drm_ptr
        sec0[0xAC..0xB0].copy_from_slice(&1u32.to_be_bytes()); // drm_count
        sec0[0xB0..0xB4].copy_from_slice(&0x30u32.to_be_bytes()); // drm_size
        sec0[0xE0..0x110].copy_from_slice(&rec);

        let enc_text = pc1(bookkey, plaintext, false).unwrap();

        // PDB header + 2-entry section table.
        let num_sections = 2u16;
        let header_len = 78 + num_sections as usize * 8; // 94
        let sec0_off = header_len as u32;
        let sec1_off = sec0_off + sec0.len() as u32;

        let mut data = vec![0u8; header_len];
        data[0x3C..0x44].copy_from_slice(b"BOOKMOBI");
        data[76..78].copy_from_slice(&num_sections.to_be_bytes());
        data[78..82].copy_from_slice(&sec0_off.to_be_bytes());
        data[86..90].copy_from_slice(&sec1_off.to_be_bytes());
        data.extend_from_slice(&sec0);
        data.extend_from_slice(&enc_text);
        data
    }

    #[test]
    fn roundtrip_type2_mobi() {
        let bookkey = [0xC3u8; 16];
        let plaintext = b"<html><body>Secret Kindle content here.</body></html>";
        let data = build_encrypted_mobi(&bookkey, "12345678", plaintext);
        let sec1_off = 94 + 0x120;

        let book = MobiBook::from_bytes(data.clone()).unwrap();
        let out = book.process(&["12345678".to_string()]).unwrap();

        // Same total length, decrypted text record, crypto type cleared.
        assert_eq!(out.len(), data.len());
        assert_eq!(&out[sec1_off..], plaintext);
        assert_eq!(&out[94 + 0xC..94 + 0xE], &[0, 0]);
    }

    #[test]
    fn wrong_pid_yields_no_valid_key() {
        let bookkey = [0xC3u8; 16];
        let data = build_encrypted_mobi(&bookkey, "12345678", b"hello");
        let book = MobiBook::from_bytes(data).unwrap();
        let err = book.process(&["87654321".to_string()]).unwrap_err();
        assert!(matches!(err, Error::NoValidKey("Kindle", _)));
    }

    #[test]
    fn unencrypted_mobi_passes_through() {
        let bookkey = [0u8; 16];
        let mut data = build_encrypted_mobi(&bookkey, "12345678", b"x");
        // Force crypto type 0 (DRM-free).
        data[94 + 0xC..94 + 0xE].copy_from_slice(&[0, 0]);
        let book = MobiBook::from_bytes(data.clone()).unwrap();
        let out = book.process(&[]).unwrap();
        assert_eq!(out, data);
    }

    /// A single-section BOOKMOBI (num_sections = 1) claiming encryption.
    fn build_one_section_mobi(crypto_type: u16) -> Vec<u8> {
        let mut sec0 = vec![0u8; 0x100];
        sec0[0..2].copy_from_slice(&1u16.to_be_bytes()); // compression
        sec0[0xC..0xE].copy_from_slice(&crypto_type.to_be_bytes());
        sec0[0x14..0x18].copy_from_slice(&0xC8u32.to_be_bytes()); // mobi_length
        sec0[0x68..0x6C].copy_from_slice(&6u32.to_be_bytes()); // mobi_version

        let num_sections = 1u16;
        let header_len = 78 + num_sections as usize * 8; // 86
        let mut data = vec![0u8; header_len];
        data[0x3C..0x44].copy_from_slice(b"BOOKMOBI");
        data[76..78].copy_from_slice(&num_sections.to_be_bytes());
        data[78..82].copy_from_slice(&(header_len as u32).to_be_bytes());
        data.extend_from_slice(&sec0);
        data
    }

    #[test]
    fn single_section_mobi_errors_not_panics() {
        let data = build_one_section_mobi(2);
        let book = MobiBook::from_bytes(data).unwrap();
        assert!(book.process(&[]).is_err());
    }

    #[test]
    fn corrupt_record_count_errors_not_panics() {
        let bookkey = [0xC3u8; 16];
        let mut data = build_encrypted_mobi(&bookkey, "12345678", b"hi");
        // Patch the record count (sec0 + 8; sec0 starts at 94) to exceed sections.
        data[94 + 8..94 + 10].copy_from_slice(&0xFFFFu16.to_be_bytes());
        let book = MobiBook::from_bytes(data).unwrap();
        assert!(book.process(&["12345678".to_string()]).is_err());
    }

    #[test]
    fn trailing_size_does_not_underflow_on_corrupt_input() {
        // Encoded sizes far exceed the record length; must return, not panic.
        let _ = trailing_size(&[0x7F, 0x7F], 0b110); // two size entries
        let _ = trailing_size(&[0x7F], 0b11); // size entry + multibyte flag
    }

    #[test]
    fn normalize_pids_handles_non_ascii() {
        // A 10-byte PID whose 8th byte is mid-character must not panic.
        let pids = vec!["XXXXXXXéX".to_string()];
        assert!(normalize_pids(&pids).is_empty());
    }
}
