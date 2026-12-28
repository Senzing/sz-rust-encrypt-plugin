//! AES-256-CBC with a key per session.
//!
//! - Values: `key ID (1) || random IV (16) || ciphertext` under the value key,
//!   which can be replaced while the repository is in use (`KeyRing`).
//! - Deterministic: `ciphertext` under a separate hash key with a zero IV. The
//!   hash key can never change: the engine derives keys and references from it.
//!
//! CBC does not authenticate. A wrong key is usually, but not always, reported;
//! the post-quantum plugin (AES-256-GCM-SIV) always reports it.

use aes::Aes256;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use sz_common::{
    EncryptionError, KeyRing, Result, SessionEncryption, SessionSettings, parse_hex_string,
};
use zeroize::Zeroizing;

const KEY_SIZE: usize = 32;
const BLOCK_SIZE: usize = 16;
const DETERMINISTIC_IV: [u8; BLOCK_SIZE] = [0; BLOCK_SIZE];

type Key = Zeroizing<[u8; KEY_SIZE]>;

/// Signature of the per-session format.
pub const AES_SESSION_SIGNATURE: &str = "AES256_CBC_v2.0";

pub struct AesSession {
    value_keys: KeyRing<Key>,
    hash_key: Key,
}

fn parse_key(hex: &str, setting: &str) -> Result<Key> {
    let bytes = Zeroizing::new(parse_hex_string(hex, setting)?);
    let mut key = Key::default();
    if bytes.len() != KEY_SIZE {
        return Err(EncryptionError::InitializationFailed {
            message: format!("{setting} must be {} hex characters", KEY_SIZE * 2),
        });
    }
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn encrypt_cbc(key: &Key, iv: &[u8; BLOCK_SIZE], plaintext: &[u8]) -> Vec<u8> {
    cbc::Encryptor::<Aes256>::new((&**key).into(), iv.into()).encrypt_padded_vec::<Pkcs7>(plaintext)
}

fn decrypt_cbc(key: &Key, iv: &[u8; BLOCK_SIZE], ciphertext: &[u8]) -> Result<Vec<u8>> {
    cbc::Decryptor::<Aes256>::new((&**key).into(), iv.into())
        .decrypt_padded_vec::<Pkcs7>(ciphertext)
        .map_err(|_| EncryptionError::DecryptionFailed {
            message: "wrong key or corrupted data".to_string(),
        })
}

impl SessionEncryption for AesSession {
    fn open(settings: &SessionSettings) -> Result<Self> {
        let hash_key = parse_key(
            settings.require("ENCRYPTION_HASH_KEY")?,
            "ENCRYPTION_HASH_KEY",
        )?;
        let value_keys = KeyRing::from_settings(
            settings,
            parse_key(settings.require("ENCRYPTION_KEY")?, "ENCRYPTION_KEY")?,
            |hex| parse_key(hex, sz_common::key_ring::SETTING_PREVIOUS_KEYS),
        )?;
        if value_keys.keys().any(|key| **key == *hash_key) {
            return Err(EncryptionError::InitializationFailed {
                message: "ENCRYPTION_HASH_KEY must differ from every value key".to_string(),
            });
        }
        Ok(Self {
            value_keys,
            hash_key,
        })
    }

    fn signature(&self) -> &str {
        AES_SESSION_SIGNATURE
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut iv = [0; BLOCK_SIZE];
        getrandom::fill(&mut iv).map_err(|_| EncryptionError::EncryptionFailed {
            message: "the system random number generator failed".to_string(),
        })?;
        let (id, key) = self.value_keys.current();
        let mut stored = vec![id];
        stored.extend_from_slice(&iv);
        stored.extend(encrypt_cbc(key, &iv, plaintext));
        Ok(stored)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let (_, key, rest) = self.value_keys.key_of(ciphertext)?;
        let (iv, sealed) =
            rest.split_first_chunk()
                .ok_or_else(|| EncryptionError::DecryptionFailed {
                    message: "the value is too short".to_string(),
                })?;
        decrypt_cbc(key, iv, sealed)
    }

    fn encrypt_deterministic(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        Ok(encrypt_cbc(&self.hash_key, &DETERMINISTIC_IV, plaintext))
    }

    fn decrypt_deterministic(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        decrypt_cbc(&self.hash_key, &DETERMINISTIC_IV, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(byte: u8) -> String {
        format!("{byte:02x}").repeat(KEY_SIZE)
    }

    fn open(value: u8, hash: u8, more: &[(&str, &str)]) -> Result<AesSession> {
        let (value, hash) = (hex(value), hex(hash));
        AesSession::open(&SessionSettings::from_pairs(
            [
                ("ENCRYPTION_KEY", value.as_str()),
                ("ENCRYPTION_HASH_KEY", hash.as_str()),
            ]
            .into_iter()
            .chain(more.iter().copied()),
        ))
    }

    #[test]
    fn round_trips_bytes_at_block_edges() {
        let plugin = open(1, 2, &[]).unwrap();
        for len in [0, 1, 15, 16, 17, 100_000] {
            let data: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();
            let value = plugin.encrypt(&data).unwrap();
            assert_eq!(value.len(), 1 + 16 + (len / 16 + 1) * 16);
            assert_eq!(plugin.decrypt(&value).unwrap(), data);
            let hash = plugin.encrypt_deterministic(&data).unwrap();
            assert_eq!(plugin.decrypt_deterministic(&hash).unwrap(), data);
        }
    }

    #[test]
    fn equal_values_look_different_and_equal_hashes_look_equal() {
        let plugin = open(1, 2, &[]).unwrap();
        assert_ne!(plugin.encrypt(b"a").unwrap(), plugin.encrypt(b"a").unwrap());
        assert_eq!(
            plugin.encrypt_deterministic(b"a").unwrap(),
            open(9, 2, &[])
                .unwrap()
                .encrypt_deterministic(b"a")
                .unwrap(),
            "the value key does not affect hashes"
        );
        assert_ne!(
            plugin.encrypt_deterministic(b"a").unwrap(),
            open(1, 3, &[])
                .unwrap()
                .encrypt_deterministic(b"a")
                .unwrap()
        );
    }

    /// NIST SP 800-38A F.2.5 (CBC-AES256.Encrypt), first block; the IV is
    /// moved into the plain text because this mode's IV is zero.
    #[test]
    fn deterministic_output_matches_the_standard() {
        let key = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
        let value = hex(1);
        let plugin = AesSession::open(&SessionSettings::from_pairs([
            ("ENCRYPTION_KEY", value.as_str()),
            ("ENCRYPTION_HASH_KEY", key),
        ]))
        .unwrap();
        let plain = parse_hex_string("6bc1bee22e409f96e93d7e117393172a", "plain").unwrap();
        let input: Vec<u8> = plain.iter().zip(0u8..).map(|(p, iv)| p ^ iv).collect();
        assert_eq!(
            plugin.encrypt_deterministic(&input).unwrap()[..BLOCK_SIZE],
            parse_hex_string("f58c4c04d6e5f1ba779eabfb5f7bfbd6", "cipher").unwrap()
        );
    }

    #[test]
    fn a_replaced_value_key_still_reads_old_values() {
        let old = open(1, 2, &[]).unwrap();
        let value = old.encrypt(b"data").unwrap();
        let previous = format!("0:{}", hex(1));
        let new = open(
            7,
            2,
            &[
                ("ENCRYPTION_KEY_ID", "1"),
                ("ENCRYPTION_PREVIOUS_KEYS", &previous),
            ],
        )
        .unwrap();
        assert_eq!(new.decrypt(&value).unwrap(), b"data");
        let rewritten = new.encrypt(b"data").unwrap();
        assert_eq!((value[0], rewritten[0]), (0, 1));
        assert!(old.decrypt(&rewritten).is_err(), "key ID 1 is unknown");
        assert_eq!(new.signature(), old.signature());
    }

    #[test]
    fn refuses_bad_settings_without_quoting_keys() {
        assert!(open(1, 1, &[]).is_err(), "one key for both uses");
        let previous = format!("1:{}", hex(2));
        assert!(open(1, 2, &[("ENCRYPTION_PREVIOUS_KEYS", &previous)]).is_err());
        let error = AesSession::open(&SessionSettings::from_pairs([
            ("ENCRYPTION_KEY", "abcd"),
            ("ENCRYPTION_HASH_KEY", hex(2).as_str()),
        ]))
        .err()
        .unwrap();
        assert!(!error.to_string().contains("abcd"));
        assert!(AesSession::open(&SessionSettings::from_pairs([])).is_err());
    }
}
