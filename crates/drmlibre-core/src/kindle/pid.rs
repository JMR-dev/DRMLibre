//! Kindle / Mobipocket PID generation.
//!
//! Ported from `kgenpids.py` and the PID helpers in `utilities.py`. A PID is an
//! 8-character device/book identifier; `checksum_pid` extends it to 10 with a
//! 2-character checksum. For an eInk Kindle, PIDs are derived from the device
//! serial number and the book's `rec209` metadata.

use crate::crypto;

/// Alphabet for PID characters (also `charMap4` in kgenpids).
pub const PID_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNPQRSTUVWXYZ123456789"; // 33 chars
/// `charMap1` — used by the Kindle-for-PC key PID path (getK4Pids, Phase 3).
#[allow(dead_code)]
pub const CHARMAP1: &[u8] = b"n5Pr6St7Uv8Wx9YzAb0Cd1Ef2Gh3Jk4M"; // 32
/// `charMap3` — base64-like alphabet used by `encode_pid`.
pub const CHARMAP3: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; // 64

/// CRC-32 table (reflected polynomial 0xEDB88320), identical to
/// `generatePidEncryptionTable`.
const CRC_TABLE: [u32; 256] = build_crc_table();

const fn build_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut value = i as u32;
        let mut j = 0;
        while j < 8 {
            if value & 1 == 0 {
                value >>= 1;
            } else {
                value = (value >> 1) ^ 0xEDB88320;
            }
            j += 1;
        }
        table[i] = value;
        i += 1;
    }
    table
}

/// The DeDRM `crc32`: a reflected CRC-32 with register init 0 and no final XOR.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        crc = CRC_TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// Append a 2-character checksum, turning an 8-char PID into a 10-char PID.
pub fn checksum_pid(s: &[u8]) -> Vec<u8> {
    let mut crc = crc32(s);
    crc ^= crc >> 16;
    let mut res = s.to_vec();
    let length = PID_ALPHABET.len() as u32;
    for _ in 0..2 {
        let b = crc & 0xFF;
        let pos = (b / length) ^ (b % length);
        res.push(PID_ALPHABET[(pos % length) as usize]);
        crc >>= 8;
    }
    res
}

/// Derive a fixed-length PID directly from a serial number.
pub fn pid_from_serial(s: &[u8], length: usize) -> Vec<u8> {
    let crc = crc32(s);
    let mut arr1 = vec![0u8; length];
    for (i, &b) in s.iter().enumerate() {
        arr1[i % length] ^= b;
    }
    let crc_bytes = [
        (crc >> 24) as u8,
        (crc >> 16) as u8,
        (crc >> 8) as u8,
        crc as u8,
    ];
    for (i, slot) in arr1.iter_mut().enumerate() {
        *slot ^= crc_bytes[i & 3];
    }
    arr1.iter()
        .map(|&b| {
            let b = b as usize;
            PID_ALPHABET[(b >> 7) + (((b >> 5) & 3) ^ (b & 0x1F))]
        })
        .collect()
}

/// Encode bytes by the `kgenpids::encode` byte-doubling scheme.
/// (Used by the Kindle-for-PC key PID path; wired in Phase 3.)
#[allow(dead_code)]
pub fn encode(data: &[u8], map: &[u8]) -> Vec<u8> {
    let len = map.len() as u32;
    let mut out = Vec::with_capacity(data.len() * 2);
    for &c in data {
        let value = c as u32;
        out.push(map[((value ^ 0x80) / len) as usize]);
        out.push(map[(value % len) as usize]);
    }
    out
}

/// MD5 then `encode` — the `encodeHash` helper. (getK4Pids path, Phase 3.)
#[allow(dead_code)]
pub fn encode_hash(data: &[u8], map: &[u8]) -> Vec<u8> {
    use md5::Digest;
    let mut h = md5::Md5::new();
    h.update(data);
    let digest = h.finalize();
    encode(&digest, map)
}

fn get_two_bits(bit_field: &[u8], offset: usize) -> u8 {
    let byte_number = offset / 4;
    let bit_position = 6 - 2 * (offset % 4);
    (bit_field[byte_number] >> bit_position) & 3
}

fn get_six_bits(bit_field: &[u8], offset: usize) -> u8 {
    let o = offset * 3;
    (get_two_bits(bit_field, o) << 4)
        + (get_two_bits(bit_field, o + 1) << 2)
        + get_two_bits(bit_field, o + 2)
}

/// Encode a (SHA-1) hash into an 8-character PID base via `charMap3`.
pub fn encode_pid(hash: &[u8]) -> Vec<u8> {
    (0..8)
        .map(|pos| CHARMAP3[get_six_bits(hash, pos) as usize])
        .collect()
}

/// Generate the device PID from a DSN (Kindle-for-PC key path, Phase 3).
#[allow(dead_code)]
pub fn generate_device_pid(dsn: &[u8], nb_roll: usize) -> Vec<u8> {
    let mut value = 0u32;
    for &b in dsn.iter().take(4) {
        let index = ((b as u32) ^ value) & 0xFF;
        value = (value >> 8) ^ CRC_TABLE[index as usize];
    }
    let seed = value;
    let mut pid = [
        (seed >> 24) & 0xFF,
        (seed >> 16) & 0xFF,
        (seed >> 8) & 0xFF,
        seed & 0xFF,
        (seed >> 24) & 0xFF,
        (seed >> 16) & 0xFF,
        (seed >> 8) & 0xFF,
        seed & 0xFF,
    ];
    let mut index = 0usize;
    for &d in dsn.iter().take(nb_roll) {
        pid[index] ^= d as u32;
        index = (index + 1) % 8;
    }
    pid.iter()
        .map(|&p| {
            let idx = ((((p >> 5) & 3) ^ p) & 0x1F) + (p >> 7);
            PID_ALPHABET[idx as usize]
        })
        .collect()
}

/// Derive candidate PIDs for a book from an eInk Kindle serial number.
///
/// `rec209`/`token` come from the book's EXTH metadata (may be empty).
pub fn get_kindle_pids(rec209: &[u8], token: &[u8], serial: &[u8]) -> Vec<String> {
    let mut input = Vec::with_capacity(serial.len() + rec209.len() + token.len());
    input.extend_from_slice(serial);
    input.extend_from_slice(rec209);
    input.extend_from_slice(token);
    let pid_hash = crypto::sha1(&input);

    let book_pid = checksum_pid(&encode_pid(&pid_hash));

    let mut kp = pid_from_serial(serial, 7);
    kp.push(b'*');
    let kindle_pid = checksum_pid(&kp);

    vec![ascii(&book_pid), ascii(&kindle_pid)]
}

fn ascii(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"test"), 4181434640);
    }

    #[test]
    fn crc_table_matches_pid_encryption_table() {
        assert_eq!(CRC_TABLE[0], 0);
        assert_eq!(CRC_TABLE[1], 0x77073096);
    }

    #[test]
    fn checksum_pid_known_vector() {
        assert_eq!(checksum_pid(b"12345678"), b"12345678EL");
    }

    #[test]
    fn pid_from_serial_known_vector() {
        assert_eq!(pid_from_serial(b"B00212345678", 8), b"VBKTRX7Q");
    }

    #[test]
    fn encode_known_vector() {
        assert_eq!(encode(b"\x00\x01\x42\xff\x80", CHARMAP1), b"6n65tPrMnn");
    }

    #[test]
    fn six_bit_helpers() {
        let field = [0x1b, 0x2c, 0x3d, 0x4e];
        assert_eq!(
            (0..4).map(|i| get_two_bits(&field, i)).collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        assert_eq!(get_six_bits(&[0xff, 0xff, 0xff, 0xff], 0), 63);
    }

    #[test]
    fn generate_device_pid_known_vector() {
        assert_eq!(generate_device_pid(b"\x12\x34\x56\x78", 4), b"22I8IQVF");
    }
}
