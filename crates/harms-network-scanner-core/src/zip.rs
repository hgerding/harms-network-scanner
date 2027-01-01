//! One compressed file in a ZIP, as small as it gets for an email. Reading never takes more room than allowed,
//! whatever the file says about itself.

use std::io::{Read, Write};

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};

use crate::Result;

const DEFLATED: u16 = 8;

pub fn is_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
}

pub fn pack(name: &str, content: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(content)?;
    let packed = encoder.finish()?;
    let mut crc = Crc::new();
    crc.update(content);
    let mut facts = Vec::new();
    // Version 2.0, name in UTF-8, compressed, and 1 January 1980 as the time.
    for number in [20u16, 0x800, DEFLATED, 0, 0x21] {
        facts.extend(number.to_le_bytes());
    }
    for number in [crc.sum(), packed.len() as u32, content.len() as u32] {
        facts.extend(number.to_le_bytes());
    }
    facts.extend((name.len() as u16).to_le_bytes());
    let mut out = b"PK\x03\x04".to_vec();
    out.extend(&facts);
    out.extend([0; 2]);
    out.extend(name.as_bytes());
    out.extend(&packed);
    let start = out.len() as u32;
    out.extend(b"PK\x01\x02\x14\x00");
    out.extend(&facts);
    out.extend([0; 16]);
    out.extend(name.as_bytes());
    let size = out.len() as u32 - start;
    out.extend(b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00");
    out.extend(size.to_le_bytes());
    out.extend(start.to_le_bytes());
    out.extend([0; 2]);
    Ok(out)
}

fn number<const N: usize>(bytes: &[u8], at: usize) -> Option<usize> {
    let part = bytes.get(at..at.checked_add(N)?)?;
    Some(part.iter().rev().fold(0, |sum, byte| sum << 8 | usize::from(*byte)))
}

/// The first file with this ending, also from a ZIP that another program made. Nothing when there is none, when it
/// is damaged, or when it holds more than `most` bytes.
pub fn unpack(bytes: &[u8], ending: &str, most: u64) -> Option<Vec<u8>> {
    // The list of files is found from the end, where a remark of up to 64 KB may follow.
    let from = bytes.len().saturating_sub(22 + 0xffff);
    let end = from + bytes[from..].windows(4).rposition(|four| four == b"PK\x05\x06")?;
    let mut at = number::<4>(bytes, end + 16)?;
    for _ in 0..number::<2>(bytes, end + 10)? {
        if bytes.get(at..at.checked_add(4)?)? != b"PK\x01\x02" {
            return None;
        }
        let name = number::<2>(bytes, at + 28)?;
        let named = bytes.get(at + 46..at + 46 + name)?;
        // A Mac adds a file about the file, with the same ending.
        if named.to_ascii_lowercase().ends_with(ending.as_bytes()) && !named.starts_with(b"__MACOSX") {
            return one(bytes, at, most);
        }
        at += 46 + name + number::<2>(bytes, at + 30)? + number::<2>(bytes, at + 32)?;
    }
    None
}

fn one(bytes: &[u8], at: usize, most: u64) -> Option<Vec<u8>> {
    let (method, sum) = (number::<2>(bytes, at + 10)?, number::<4>(bytes, at + 16)?);
    let (packed, start) = (number::<4>(bytes, at + 20)?, number::<4>(bytes, at + 42)?);
    let start = start + 30 + number::<2>(bytes, start + 26)? + number::<2>(bytes, start + 28)?;
    let packed = bytes.get(start..start.checked_add(packed)?)?;
    let mut content = Vec::new();
    match method {
        0 => packed.take(most + 1).read_to_end(&mut content).ok()?,
        8 => DeflateDecoder::new(packed).take(most + 1).read_to_end(&mut content).ok()?,
        _ => return None,
    };
    let mut crc = Crc::new();
    crc.update(&content);
    (content.len() as u64 <= most && crc.sum() as usize == sum).then_some(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packs_and_unpacks_but_never_more_than_allowed() {
        let text = b"scan ".repeat(200_000);
        let packed = pack("history.json", &text).unwrap();
        assert!(is_zip(&packed) && packed.len() < text.len() / 100);
        assert_eq!(unpack(&packed, ".json", 1_000_000).unwrap(), text);
        // Small outside and huge inside.
        assert_eq!(unpack(&packed, ".json", 999_999), None);
        assert_eq!(unpack(&packed, ".txt", 1_000_000), None);
    }

    #[test]
    fn damage_is_noticed_anywhere() {
        let packed = pack("a.json", b"{\"kind\": \"something to read\"}").unwrap();
        for end in 0..packed.len() - 2 {
            assert_eq!(unpack(&packed[..end], ".json", 1000), None);
        }
        for at in 0..packed.len() {
            for value in [0, 0xff, packed[at] ^ 1] {
                let mut bad = packed.clone();
                bad[at] = value;
                // Most changes are noticed, some are in a part that does not matter, and none ends the program.
                if let Some(content) = unpack(&bad, ".json", 1000) {
                    assert_eq!(content, b"{\"kind\": \"something to read\"}");
                }
            }
        }
    }
}
