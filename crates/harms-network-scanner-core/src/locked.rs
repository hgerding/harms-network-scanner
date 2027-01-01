//! Encrypting with a password. Nothing here is of our own making: Argon2id turns the password into a key
//! (RFC 9106, with its settings for computers with less memory), and ChaCha20-Poly1305 encrypts and notices
//! every change (RFC 8439).

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};

use crate::{Error, Result, invalid};

/// Somebody who has the file can try passwords for as long as they like, so a very short one is no use.
pub const LEAST_PASSWORD: usize = 8;
pub const MOST_PASSWORD: usize = 200;
/// Says what was used, so that another way can come later. The settings belong to the name and are not in the
/// file, or a file could ask for any amount of memory.
const METHOD: &str = "argon2id-chacha20poly1305";
const MEMORY_KIB: u32 = 64 * 1024;
const ROUNDS: u32 = 3;
const LANES: u32 = 4;

/// Encrypted bytes, and what somebody with the password needs to read them. All but the method is in hexadecimal.
#[derive(Serialize, Deserialize)]
pub struct Locked {
    method: String,
    salt: String,
    nonce: String,
    data: String,
}

pub fn lock(bytes: &[u8], password: &str) -> Result<Locked> {
    let password = password.trim();
    let letters = password.chars().count();
    if !(LEAST_PASSWORD..=MOST_PASSWORD).contains(&letters) {
        return Err(invalid(format!("the password needs {LEAST_PASSWORD} to {MOST_PASSWORD} letters")));
    }
    let (mut salt, mut nonce) = ([0; 16], [0; 12]);
    for random in [&mut salt[..], &mut nonce[..]] {
        getrandom::fill(random).map_err(|error| Error::Io(std::io::Error::other(error.to_string())))?;
    }
    let data = ChaCha20Poly1305::new(&key(password, &salt)?)
        .encrypt(&Nonce::from(nonce), bytes)
        .map_err(|_| invalid("this is too much to encrypt"))?;
    Ok(Locked { method: METHOD.into(), salt: to_hex(&salt), nonce: to_hex(&nonce), data: to_hex(&data) })
}

pub fn unlock(locked: &Locked, password: &str) -> Result<Vec<u8>> {
    if locked.method != METHOD {
        return Err(invalid("this file was made by a newer version of the program; update the program here first"));
    }
    let wrong = || invalid("this password is not right, or the file is damaged");
    let salt: [u8; 16] = from_hex(&locked.salt).and_then(|salt| salt.try_into().ok()).ok_or_else(wrong)?;
    let nonce: [u8; 12] = from_hex(&locked.nonce).and_then(|nonce| nonce.try_into().ok()).ok_or_else(wrong)?;
    let data = from_hex(&locked.data).ok_or_else(wrong)?;
    // Spaces around it come from copying, and nobody would find them.
    let password: String = password.trim().chars().take(MOST_PASSWORD + 1).collect();
    ChaCha20Poly1305::new(&key(&password, &salt)?).decrypt(&Nonce::from(nonce), data.as_slice()).map_err(|_| wrong())
}

fn key(password: &str, salt: &[u8]) -> Result<Key> {
    let failed = |error: argon2::Error| invalid(format!("the password could not be used: {error}"));
    let params = Params::new(MEMORY_KIB, ROUNDS, LANES, Some(32)).map_err(failed)?;
    let mut memory = vec![Block::default(); params.block_count()];
    let mut key = [0; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password.as_bytes(), salt, &mut key, &mut memory)
        .map_err(failed)?;
    Ok(key.into())
}

fn to_hex(bytes: &[u8]) -> String {
    let digit = |half: u8| char::from(b"0123456789abcdef"[usize::from(half)]);
    bytes.iter().flat_map(|byte| [digit(byte >> 4), digit(byte & 15)]).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let pairs = text.as_bytes().chunks(2);
    pairs.map(|pair| Some((digit(pair[0])? * 16 + digit(*pair.get(1)?)?) as u8)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_password_opens_it() {
        let locked = lock(b"secret scans", " long password\n").unwrap();
        assert_eq!(unlock(&locked, "long password ").unwrap(), b"secret scans");
        let text = serde_json::to_string(&locked).unwrap();
        assert!(!text.contains(&to_hex(b"secret")) && !text.contains("password"));
        for wrong in ["", "long passwore", &"x".repeat(1_000_000)] {
            assert!(unlock(&locked, wrong).is_err());
        }
        let again = lock(b"secret scans", "long password").unwrap();
        assert!(again.salt != locked.salt && again.nonce != locked.nonce && again.data != locked.data);
        for short in ["", "1234567", "  1234567  ", &"x".repeat(201)] {
            assert!(lock(b"x", short).is_err());
        }
    }

    #[test]
    fn a_changed_file_does_not_open() {
        let fresh = || lock(b"secret scans", "long password").unwrap();
        let good = fresh();
        let other = |change: &dyn Fn(&mut Locked)| {
            let mut bad: Locked = serde_json::from_str(&serde_json::to_string(&good).unwrap()).unwrap();
            change(&mut bad);
            unlock(&bad, "long password")
        };
        assert!(other(&|_| ()).is_ok());
        assert!(other(&|bad| bad.data.replace_range(..1, if bad.data.starts_with('0') { "1" } else { "0" })).is_err());
        assert!(other(&|bad| bad.data.truncate(20)).is_err());
        assert!(other(&|bad| bad.data.push('0')).is_err());
        assert!(other(&|bad| bad.data.clear()).is_err());
        assert!(other(&|bad| bad.data = "é".repeat(20)).is_err());
        assert!(other(&|bad| bad.salt.clear()).is_err());
        assert!(other(&|bad| bad.nonce.push_str("00")).is_err());
        assert!(other(&|bad| bad.method.push('2')).unwrap_err().to_string().contains("newer version"));
    }

    /// Computed with the reference program of Argon2 and with OpenSSL, so other programs can read these files too.
    #[test]
    fn it_is_the_official_way() {
        let locked = Locked {
            method: METHOD.into(),
            salt: "000102030405060708090a0b0c0d0e0f".into(),
            nonce: "101112131415161718191a1b".into(),
            data: "19aaf47d922574d91541454a31474504cf201b7b235fad997664c3ba2fb8345431edfe9b".into(),
        };
        assert_eq!(unlock(&locked, "correct horse battery").unwrap(), b"hello from elsewhere");
    }
}
