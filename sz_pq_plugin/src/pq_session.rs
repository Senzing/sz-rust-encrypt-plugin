//! AES-256-GCM-SIV with keys per session, each wrapped with ML-KEM-1024.
//!
//! - Values: `key ID (1) || nonce (12) || ciphertext || tag (16)` with a random
//!   nonce, under the value key, which can be replaced while the repository is
//!   in use (`KeyRing`). The key ID is authenticated.
//! - Deterministic: `ciphertext || tag` under a separate hash key with a zero
//!   nonce. The hash key can never change: the engine derives keys and
//!   references from it. It can be wrapped again (`rewrap_data_key`).
//!
//! Nothing is padded, so a stored value shows its exact length.
//!
//! Settings: `ENCRYPTION_KEY` is the decapsulation key seed that unwraps
//! `ENCRYPTION_WRAPPED_KEY` (the value key), `ENCRYPTION_HASH_KEY` (the wrapped
//! hash key) and the keys of `ENCRYPTION_PREVIOUS_KEYS`; all hex.

use crate::key_wrap::{
    DECAP_SEED_LEN, WRAPPED_KEY_LEN, decode_hex_secret, key_check_value, unwrap_data_key,
};
use aes_gcm_siv::aead::{Aead, Generate, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use sz_common::key_ring::SETTING_PREVIOUS_KEYS;
use sz_common::{EncryptionError, KeyRing, Result, SessionEncryption, SessionSettings};
use zeroize::Zeroizing;

const NONCE_LEN: usize = 12;
const AAD_DETERMINISTIC: &[u8] = b"sz_pq_plugin/v2/deterministic";
const AAD_VALUE: &[u8] = b"sz_pq_plugin/v2/value/";

/// Signature prefix of the per-session format; the hash key's check value follows.
pub const SESSION_SIGNATURE_PREFIX: &str = "GCMSIV_MLKEM_v2_";

/// Boxed: moving the provider must not copy a key schedule.
type Cipher = Box<Aes256GcmSiv>;

pub struct PqSession {
    value_keys: KeyRing<Cipher>,
    hash_key: Cipher,
    signature: String,
}

fn failed(message: String) -> EncryptionError {
    EncryptionError::InitializationFailed { message }
}

fn decode_exact(hex: &str, setting: &str, len: usize) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = decode_hex_secret(hex, setting)?;
    if bytes.len() != len {
        return Err(failed(format!(
            "{setting} must be {} hex characters",
            len * 2
        )));
    }
    Ok(bytes)
}

fn value_aad(id: u8) -> Vec<u8> {
    [AAD_VALUE, &[id]].concat()
}

fn seal(cipher: &Aes256GcmSiv, nonce: &Nonce, aad: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    cipher
        .encrypt(nonce, Payload { msg, aad })
        .map_err(|_| EncryptionError::EncryptionFailed {
            message: "AES-GCM-SIV encryption failed".to_string(),
        })
}

fn open_sealed(cipher: &Aes256GcmSiv, nonce: &Nonce, aad: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    cipher
        .decrypt(nonce, Payload { msg, aad })
        .map_err(|_| EncryptionError::DecryptionFailed {
            message: "authentication failed (wrong key or corrupted data)".to_string(),
        })
}

impl SessionEncryption for PqSession {
    fn open(settings: &SessionSettings) -> Result<Self> {
        let seed = decode_exact(
            settings.require("ENCRYPTION_KEY")?,
            "ENCRYPTION_KEY",
            DECAP_SEED_LEN,
        )?;
        let mut data_keys = Vec::new();
        let mut unwrap = |hex: &str, setting: &str| -> Result<Cipher> {
            let key = unwrap_data_key(&seed, &decode_exact(hex, setting, WRAPPED_KEY_LEN)?)?;
            let cipher = Box::new(Aes256GcmSiv::new((&**key).into()));
            data_keys.push(key);
            Ok(cipher)
        };
        // The hash key is unwrapped first: the check below compares it with the rest.
        let hash_key = unwrap(
            settings.require("ENCRYPTION_HASH_KEY")?,
            "ENCRYPTION_HASH_KEY",
        )?;
        let current = unwrap(
            settings.require("ENCRYPTION_WRAPPED_KEY")?,
            "ENCRYPTION_WRAPPED_KEY",
        )?;
        let value_keys =
            KeyRing::from_settings(settings, current, |hex| unwrap(hex, SETTING_PREVIOUS_KEYS))?;
        if let Some((hash, values)) = data_keys.split_first()
            && values.iter().any(|value| ***value == ***hash)
        {
            return Err(failed(
                "ENCRYPTION_HASH_KEY must differ from every value key".to_string(),
            ));
        }
        let signature = format!("{SESSION_SIGNATURE_PREFIX}{}", key_check_value(&hash_key)?);
        Ok(Self {
            value_keys,
            hash_key,
            signature,
        })
    }

    /// Names the format and the hash key, so it survives a change of value key.
    fn signature(&self) -> &str {
        &self.signature
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Nonce::try_generate().map_err(|_| EncryptionError::EncryptionFailed {
            message: "the system random number generator failed".to_string(),
        })?;
        let (id, cipher) = self.value_keys.current();
        let sealed = seal(cipher, &nonce, &value_aad(id), plaintext)?;
        Ok([&[id], nonce.as_slice(), &sealed].concat())
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let (id, cipher, rest) = self.value_keys.key_of(ciphertext)?;
        let (nonce, sealed) = rest.split_first_chunk::<NONCE_LEN>().ok_or_else(|| {
            EncryptionError::DecryptionFailed {
                message: "the value is too short".to_string(),
            }
        })?;
        open_sealed(cipher, &Nonce::from(*nonce), &value_aad(id), sealed)
    }

    fn encrypt_deterministic(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        seal(
            &self.hash_key,
            &Nonce::default(),
            AAD_DETERMINISTIC,
            plaintext,
        )
    }

    fn decrypt_deterministic(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        open_sealed(
            &self.hash_key,
            &Nonce::default(),
            AAD_DETERMINISTIC,
            ciphertext,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_SIGNATURE_LEN;
    use crate::key_wrap::{
        generate_data_key, generate_keypair, rewrap_data_key, to_hex, wrap_data_key,
    };

    /// A key pair and what it takes to wrap keys for it.
    struct Kms {
        seed: Zeroizing<Vec<u8>>,
        public: Vec<u8>,
    }

    impl Kms {
        fn new() -> Self {
            let (seed, public) = generate_keypair().unwrap();
            Self { seed, public }
        }
        fn wrapped(&self) -> String {
            to_hex(&wrap_data_key(&self.public, &generate_data_key()).unwrap())
        }
        fn open(&self, value: &str, hash: &str, more: &[(&str, &str)]) -> Result<PqSession> {
            let seed = to_hex(&self.seed);
            PqSession::open(&SessionSettings::from_pairs(
                [
                    ("ENCRYPTION_KEY", seed.as_str()),
                    ("ENCRYPTION_WRAPPED_KEY", value),
                    ("ENCRYPTION_HASH_KEY", hash),
                ]
                .into_iter()
                .chain(more.iter().copied()),
            ))
        }
    }

    #[test]
    fn round_trips_bytes_at_their_exact_length() {
        let kms = Kms::new();
        let plugin = kms.open(&kms.wrapped(), &kms.wrapped(), &[]).unwrap();
        for len in [0, 1, 16, 100_000] {
            let data = vec![0xFF; len];
            let value = plugin.encrypt(&data).unwrap();
            assert_eq!(value.len(), len + 29, "key ID, nonce and tag");
            assert_eq!(plugin.decrypt(&value).unwrap(), data);
            let hash = plugin.encrypt_deterministic(&data).unwrap();
            assert_eq!(hash.len(), len + 16);
            assert_eq!(plugin.decrypt_deterministic(&hash).unwrap(), data);
        }
        assert_ne!(plugin.encrypt(b"a").unwrap(), plugin.encrypt(b"a").unwrap());
        assert!(plugin.signature().len() <= MAX_SIGNATURE_LEN);
    }

    #[test]
    fn any_changed_byte_is_reported() {
        let kms = Kms::new();
        let plugin = kms.open(&kms.wrapped(), &kms.wrapped(), &[]).unwrap();
        let value = plugin.encrypt(b"data").unwrap();
        for i in 0..value.len() {
            let mut changed = value.clone();
            changed[i] ^= 1;
            assert!(
                matches!(
                    plugin.decrypt(&changed),
                    Err(EncryptionError::DecryptionFailed { .. })
                ),
                "byte {i}"
            );
        }
    }

    #[test]
    fn a_replaced_value_key_keeps_hashes_and_old_values() {
        let kms = Kms::new();
        let (first, hash) = (kms.wrapped(), kms.wrapped());
        let old = kms.open(&first, &hash, &[]).unwrap();
        let previous = format!("0:{first}");
        let new = kms
            .open(
                &kms.wrapped(),
                &hash,
                &[
                    ("ENCRYPTION_KEY_ID", "1"),
                    ("ENCRYPTION_PREVIOUS_KEYS", &previous),
                ],
            )
            .unwrap();
        let value = old.encrypt(b"data").unwrap();
        assert_eq!(new.decrypt(&value).unwrap(), b"data");
        assert!(old.decrypt(&new.encrypt(b"data").unwrap()).is_err());
        assert_eq!(
            new.encrypt_deterministic(b"a").unwrap(),
            old.encrypt_deterministic(b"a").unwrap()
        );
        assert_eq!(new.signature(), old.signature());
    }

    #[test]
    fn a_new_wrapping_key_changes_nothing_stored() {
        let (kms, next) = (Kms::new(), Kms::new());
        let (value, hash) = (kms.wrapped(), kms.wrapped());
        let old = kms.open(&value, &hash, &[]).unwrap();
        let rewrap = |wrapped: &str| {
            let wrapped = decode_hex_secret(wrapped, "wrapped").unwrap();
            to_hex(&rewrap_data_key(&kms.seed, &wrapped, &next.public).unwrap())
        };
        let new = next.open(&rewrap(&value), &rewrap(&hash), &[]).unwrap();
        assert_eq!(new.decrypt(&old.encrypt(b"x").unwrap()).unwrap(), b"x");
        assert_eq!(
            new.encrypt_deterministic(b"x").unwrap(),
            old.encrypt_deterministic(b"x").unwrap()
        );
    }

    #[test]
    fn refuses_one_key_for_both_uses() {
        let kms = Kms::new();
        let wrapped = kms.wrapped();
        assert!(kms.open(&wrapped, &wrapped, &[]).is_err());
    }
}
