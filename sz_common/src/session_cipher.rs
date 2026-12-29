//! The stored format of the AES and post-quantum plugins: AES-256-GCM-SIV
//! (RFC 8452) under two keys. The plugins differ only in how they get the keys.
//!
//! - Values: `key ID (1) || nonce (12) || ciphertext || tag (16)` with a random
//!   nonce, under the value key, which can be replaced while the repository is
//!   in use (`KeyRing`). The key ID is authenticated.
//! - Deterministic: `ciphertext || tag` under the hash key with a zero nonce.
//!   The hash key can never change: the engine derives keys and references from
//!   the output.
//!
//! A wrong key or a changed byte is always reported. Nothing is padded, so a
//! stored value shows its exact length.

use crate::key_ring::SETTING_PREVIOUS_KEYS;
use crate::{EncryptionError, KeyRing, Result, SecretBytes, SessionSettings};
use aes_gcm_siv::aead::{Aead, Generate, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};

pub const SESSION_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const SETTING_HASH_KEY: &str = "ENCRYPTION_HASH_KEY";
const AAD_DETERMINISTIC: &[u8] = b"sz_session/v2/deterministic";
const AAD_VALUE: &[u8] = b"sz_session/v2/value/";
const AAD_KEY_CHECK: &[u8] = b"sz_session/v2/key-check";

pub type SessionKey = SecretBytes<SESSION_KEY_LEN>;

/// Boxed for the same reason: it holds the key schedule.
type Cipher = Box<Aes256GcmSiv>;

pub struct SessionCipher {
    value_keys: KeyRing<Cipher>,
    hash_key: Cipher,
    signature: String,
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

/// The signature of a repository whose hash key is `hash_key`: the plugin's
/// prefix and a check value of the key, which does not disclose it.
pub fn signature_of(prefix: &str, hash_key: &SessionKey) -> Result<String> {
    let cipher = Box::new(Aes256GcmSiv::new((&***hash_key).into()));
    Ok(format!("{prefix}{}", key_check_value(&cipher)?))
}

/// Eight hex characters that name a key without disclosing it.
fn key_check_value(cipher: &Aes256GcmSiv) -> Result<String> {
    let tag = seal(cipher, &Nonce::default(), AAD_KEY_CHECK, b"")?;
    Ok(tag[..4].iter().map(|byte| format!("{byte:02x}")).collect())
}

impl SessionCipher {
    /// Reads the hash key from `ENCRYPTION_HASH_KEY`, the value key from
    /// `value_key_setting` and earlier value keys from
    /// `ENCRYPTION_PREVIOUS_KEYS`. `key(text, setting)` turns a setting's text
    /// into the key. The signature is `signature_prefix` and a check value of
    /// the hash key, so it survives a change of value key.
    pub fn from_settings(
        settings: &SessionSettings,
        signature_prefix: &str,
        value_key_setting: &str,
        key: impl Fn(&str, &str) -> Result<SessionKey>,
    ) -> Result<Self> {
        let hash = key(settings.require(SETTING_HASH_KEY)?, SETTING_HASH_KEY)?;
        let value_cipher = |text: &str, setting: &str| -> Result<Cipher> {
            let value = key(text, setting)?;
            if **value == **hash {
                return Err(EncryptionError::InitializationFailed {
                    message: format!("{SETTING_HASH_KEY} must differ from every value key"),
                });
            }
            Ok(Box::new(Aes256GcmSiv::new((&**value).into())))
        };
        let current = value_cipher(settings.require(value_key_setting)?, value_key_setting)?;
        let value_keys = KeyRing::from_settings(settings, current, |text| {
            value_cipher(text, SETTING_PREVIOUS_KEYS)
        })?;
        let hash_key = Box::new(Aes256GcmSiv::new((&**hash).into()));
        let signature = signature_of(signature_prefix, &hash)?;
        Ok(Self {
            value_keys,
            hash_key,
            signature,
        })
    }

    pub fn signature(&self) -> &str {
        &self.signature
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Nonce::try_generate().map_err(|_| EncryptionError::EncryptionFailed {
            message: "the system random number generator failed".to_string(),
        })?;
        let (id, cipher) = self.value_keys.current();
        let sealed = seal(cipher, &nonce, &value_aad(id), plaintext)?;
        Ok([&[id], nonce.as_slice(), &sealed].concat())
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let (id, cipher, rest) = self.value_keys.key_of(ciphertext)?;
        let (nonce, sealed) = rest.split_first_chunk::<NONCE_LEN>().ok_or_else(|| {
            EncryptionError::DecryptionFailed {
                message: "the value is too short".to_string(),
            }
        })?;
        open_sealed(cipher, &Nonce::from(*nonce), &value_aad(id), sealed)
    }

    pub fn encrypt_deterministic(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        seal(
            &self.hash_key,
            &Nonce::default(),
            AAD_DETERMINISTIC,
            plaintext,
        )
    }

    pub fn decrypt_deterministic(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        open_sealed(
            &self.hash_key,
            &Nonce::default(),
            AAD_DETERMINISTIC,
            ciphertext,
        )
    }
}

/// Implements `SessionEncryption` for `$type`, a wrapper of `SessionCipher`,
/// except `open`, which is `$open`.
#[macro_export]
macro_rules! session_cipher_provider {
    ($type:ty, $open:expr) => {
        impl $crate::SessionEncryption for $type {
            fn open(settings: &$crate::SessionSettings) -> $crate::Result<Self> {
                $open(settings).map(Self)
            }
            fn signature(&self) -> &str {
                self.0.signature()
            }
            fn output_format(&self) -> $crate::OutputFormat {
                $crate::OutputFormat::Binary
            }
            fn encrypt(&self, plaintext: &[u8]) -> $crate::Result<Vec<u8>> {
                self.0.encrypt(plaintext)
            }
            fn decrypt(&self, ciphertext: &[u8]) -> $crate::Result<Vec<u8>> {
                self.0.decrypt(ciphertext)
            }
            fn encrypt_deterministic(&self, plaintext: &[u8]) -> $crate::Result<Vec<u8>> {
                self.0.encrypt_deterministic(plaintext)
            }
            fn decrypt_deterministic(&self, ciphertext: &[u8]) -> $crate::Result<Vec<u8>> {
                self.0.decrypt_deterministic(ciphertext)
            }
        }
    };
}
