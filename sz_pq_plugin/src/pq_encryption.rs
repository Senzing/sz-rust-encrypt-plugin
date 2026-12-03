//! AES-256-GCM-SIV (RFC 8452) field encryption with an ML-KEM-1024 wrapped key.
//!
//! Every value, including the empty string, is PKCS#7-padded to a 16-byte
//! multiple before sealing, so the stored length reveals only the length
//! rounded up to 16 bytes (as with the AES-256-CBC plugin), and every stored
//! value is authenticated.
//!
//! Field formats (after the `ENC:` prefix, base64):
//!
//! - deterministic: `ciphertext || tag` under a fixed zero nonce. GCM-SIV is
//!   nonce-misuse resistant: the fixed nonce adds plaintext equality to what is
//!   revealed, which hashed / indexed fields need. All deterministic values
//!   then share one derived key, whose RFC 8452 single-key bound is about 2^48
//!   blocks (on the order of 10^14 values) per data key.
//! - non-deterministic: `nonce (12) || ciphertext || tag` with a random nonce.
//!
//! Each mode uses its own associated data, so a value from one mode never
//! decrypts in the other. The associated data carries no row or field context
//! (the plugin API passes none), so a valid value copied to another row or
//! field of the same mode still decrypts.

use crate::SIGNATURE_PREFIX;
use crate::key_wrap::{
    DECAP_SEED_LEN, DataKey, WRAPPED_KEY_LEN, decode_hex_secret, key_check_value, unwrap_data_key,
};
use aes_gcm_siv::aead::{Aead, Generate, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use base64::{Engine as _, engine::general_purpose};
use std::env::VarError;
use sz_common::{
    EncryptionError, EncryptionProvider, Result, add_encryption_prefix, remove_encryption_prefix,
};
use zeroize::Zeroizing;

/// Environment variable holding the hex ML-KEM-1024 decapsulation key seed.
pub const ENV_DECAP_KEY: &str = "SZ_PQ_DECAP_KEY";
/// Environment variable holding the hex ML-KEM-1024 wrapped data key.
pub const ENV_WRAPPED_KEY: &str = "SZ_PQ_WRAPPED_KEY";

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const PAD_BLOCK: usize = 16;
const AAD_DETERMINISTIC: &[u8] = b"sz_pq_plugin/v1/deterministic";
const AAD_RANDOMIZED: &[u8] = b"sz_pq_plugin/v1/randomized";

/// Post-quantum field encryption provider.
///
/// The cipher (whose key schedule is wiped on drop) is built once at init and
/// kept on the heap, so moving the provider never copies key material.
#[derive(Default)]
pub struct PqEncryption {
    cipher: Option<Box<Aes256GcmSiv>>,
    signature: String,
}

impl PqEncryption {
    /// Create an uninitialized instance; call `init()` (or `init_with_hex`) before use.
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialize from hex strings instead of environment variables.
    pub fn init_with_hex(&mut self, decap_key_hex: &str, wrapped_key_hex: &str) -> Result<()> {
        let seed = decode_hex_secret(decap_key_hex, ENV_DECAP_KEY)?;
        if seed.len() != DECAP_SEED_LEN {
            return Err(EncryptionError::InitializationFailed {
                message: format!(
                    "{ENV_DECAP_KEY} must be {} hex characters",
                    DECAP_SEED_LEN * 2
                ),
            });
        }
        let wrapped = decode_hex_secret(wrapped_key_hex, ENV_WRAPPED_KEY)?;
        if wrapped.len() != WRAPPED_KEY_LEN {
            return Err(EncryptionError::InitializationFailed {
                message: format!(
                    "{ENV_WRAPPED_KEY} must be {} hex characters",
                    WRAPPED_KEY_LEN * 2
                ),
            });
        }
        *self = Self::from_data_key(&unwrap_data_key(&seed, &wrapped)?)?;
        Ok(())
    }

    /// Build a provider from an unwrapped data key.
    fn from_data_key(key: &DataKey) -> Result<Self> {
        let cipher = Box::new(Aes256GcmSiv::new((&***key).into()));
        let signature = format!("{SIGNATURE_PREFIX}{}", key_check_value(&cipher)?);
        Ok(Self {
            cipher: Some(cipher),
            signature,
        })
    }

    fn cipher(&self) -> Result<&Aes256GcmSiv> {
        self.cipher
            .as_deref()
            .ok_or(EncryptionError::NotInitialized)
    }

    /// PKCS#7-pad to a `PAD_BLOCK` multiple (always adds 1..=16 bytes).
    fn pad(plaintext: &str) -> Vec<u8> {
        let bytes = plaintext.as_bytes();
        let pad_len = PAD_BLOCK - bytes.len() % PAD_BLOCK;
        let mut padded = Vec::with_capacity(bytes.len() + pad_len);
        padded.extend_from_slice(bytes);
        padded.resize(bytes.len() + pad_len, pad_len as u8);
        padded
    }

    /// Remove PKCS#7 padding from authenticated plaintext.
    fn unpad(mut padded: Vec<u8>) -> Result<Vec<u8>> {
        let invalid = || EncryptionError::DecryptionFailed {
            message: "Invalid padding".to_string(),
        };
        let pad_len = usize::from(*padded.last().ok_or_else(invalid)?);
        if pad_len == 0 || pad_len > PAD_BLOCK || pad_len > padded.len() {
            return Err(invalid());
        }
        let data_len = padded.len() - pad_len;
        if padded[data_len..]
            .iter()
            .any(|&b| usize::from(b) != pad_len)
        {
            return Err(invalid());
        }
        padded.truncate(data_len);
        Ok(padded)
    }

    fn seal(&self, nonce: &Nonce, aad: &[u8], plaintext: &str) -> Result<Vec<u8>> {
        let padded = Zeroizing::new(Self::pad(plaintext));
        self.cipher()?
            .encrypt(nonce, Payload { msg: &padded, aad })
            .map_err(|_| EncryptionError::EncryptionFailed {
                message: "AES-GCM-SIV encryption failed".to_string(),
            })
    }

    fn open(&self, nonce: &Nonce, aad: &[u8], sealed: &[u8]) -> Result<String> {
        let padded = self
            .cipher()?
            .decrypt(nonce, Payload { msg: sealed, aad })
            .map_err(|_| EncryptionError::DecryptionFailed {
                message: "Authentication failed (wrong key or corrupted data)".to_string(),
            })?;
        String::from_utf8(Self::unpad(padded)?).map_err(|_| EncryptionError::DecryptionFailed {
            message: "Decrypted data is not valid UTF-8".to_string(),
        })
    }

    /// Strip the prefix and base64, rejecting anything shorter than `min_len`.
    fn decode(ciphertext: &str, min_len: usize) -> Result<Vec<u8>> {
        let encoded = remove_encryption_prefix(ciphertext).map_err(|_| {
            EncryptionError::DecryptionFailed {
                message: "Missing encryption prefix".to_string(),
            }
        })?;
        let bytes = general_purpose::STANDARD.decode(encoded).map_err(|e| {
            EncryptionError::DecryptionFailed {
                message: format!("Base64 decode error: {e}"),
            }
        })?;
        if bytes.len() < min_len {
            return Err(EncryptionError::DecryptionFailed {
                message: "Encrypted data too short".to_string(),
            });
        }
        Ok(bytes)
    }

    fn encode(bytes: &[u8]) -> String {
        add_encryption_prefix(&general_purpose::STANDARD.encode(bytes))
    }
}

/// Read a key from the environment without ever echoing its value.
fn read_env(name: &str) -> Result<Zeroizing<String>> {
    std::env::var(name).map(Zeroizing::new).map_err(|e| {
        let message = match e {
            VarError::NotPresent => format!("{name} environment variable not set"),
            VarError::NotUnicode(_) => format!("{name} environment variable is not valid UTF-8"),
        };
        EncryptionError::InitializationFailed { message }
    })
}

impl EncryptionProvider for PqEncryption {
    fn init(&mut self) -> Result<()> {
        let decap = read_env(ENV_DECAP_KEY)?;
        let wrapped = read_env(ENV_WRAPPED_KEY)?;
        self.init_with_hex(&decap, &wrapped)
    }

    fn close(&mut self) -> Result<()> {
        *self = Self::default();
        Ok(())
    }

    /// `GCMSIV_MLKEM1024_` plus an 8-hex key check value: identifies both the
    /// format and the data key, so the engine refuses a process whose data key
    /// differs from the one the repository was written with.
    fn signature(&self) -> &str {
        &self.signature
    }

    fn encrypt(&self, plaintext: &str) -> Result<String> {
        let nonce = Nonce::try_generate().map_err(|_| EncryptionError::EncryptionFailed {
            message: "System random number generator failed".to_string(),
        })?;
        let sealed = self.seal(&nonce, AAD_RANDOMIZED, plaintext)?;
        let mut out = Vec::with_capacity(NONCE_LEN + sealed.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&sealed);
        Ok(Self::encode(&out))
    }

    fn encrypt_deterministic(&self, plaintext: &str) -> Result<String> {
        let sealed = self.seal(&Nonce::default(), AAD_DETERMINISTIC, plaintext)?;
        Ok(Self::encode(&sealed))
    }

    fn decrypt(&self, ciphertext: &str) -> Result<String> {
        let bytes = Self::decode(ciphertext, NONCE_LEN + PAD_BLOCK + TAG_LEN)?;
        let (nonce, sealed) = bytes.split_at(NONCE_LEN);
        let nonce = Nonce::try_from(nonce).map_err(|_| EncryptionError::DecryptionFailed {
            message: "Invalid nonce length".to_string(),
        })?;
        self.open(&nonce, AAD_RANDOMIZED, sealed)
    }

    fn decrypt_deterministic(&self, ciphertext: &str) -> Result<String> {
        let bytes = Self::decode(ciphertext, PAD_BLOCK + TAG_LEN)?;
        self.open(&Nonce::default(), AAD_DETERMINISTIC, &bytes)
    }

    fn validate_signature(&self, signature: &str) -> Result<()> {
        if self.cipher.is_some() && signature == self.signature {
            Ok(())
        } else {
            Err(EncryptionError::InvalidSignature {
                signature: signature.to_string(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_SIGNATURE_LEN;
    use crate::key_wrap::{
        DATA_KEY_LEN, KEY_CHECK_HEX_LEN, generate_data_key, generate_keypair, to_hex, wrap_data_key,
    };

    fn provider() -> PqEncryption {
        let (seed, ek) = generate_keypair().unwrap();
        let wrapped = wrap_data_key(&ek, &generate_data_key()).unwrap();
        let mut p = PqEncryption::new();
        p.init_with_hex(&to_hex(&seed), &to_hex(&wrapped)).unwrap();
        p
    }

    /// Provider with the fixed data key 0x00..=0x1f, for known-answer tests.
    fn fixed_key_provider() -> PqEncryption {
        let mut key: DataKey = Box::new(Zeroizing::new([0u8; DATA_KEY_LEN]));
        for (i, b) in key.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        PqEncryption::from_data_key(&key).unwrap()
    }

    const SAMPLES: &[&str] = &[
        "",
        "a",
        "John Smith",
        "123 Main St, Springfield",
        "héllo wörld 日本語 🙂",
        "exactly sixteen!",
    ];

    #[test]
    fn test_round_trip_both_modes() {
        let p = provider();
        for s in SAMPLES {
            assert_eq!(p.decrypt(&p.encrypt(s).unwrap()).unwrap(), *s);
            let d = p.encrypt_deterministic(s).unwrap();
            assert_eq!(p.decrypt_deterministic(&d).unwrap(), *s);
        }
    }

    #[test]
    fn test_deterministic_is_stable_and_randomized_is_not() {
        let p = provider();
        let s = "John Smith";
        assert_eq!(
            p.encrypt_deterministic(s).unwrap(),
            p.encrypt_deterministic(s).unwrap()
        );
        assert_ne!(p.encrypt(s).unwrap(), p.encrypt(s).unwrap());
        assert_ne!(
            p.encrypt_deterministic("John Smith").unwrap(),
            p.encrypt_deterministic("John Smyth").unwrap()
        );
    }

    #[test]
    fn test_ciphertext_sizes_hide_exact_length() {
        let p = provider();
        // 20 bytes pads to 32: ENC: + base64(32 + 16 tag) = 4 + 64
        assert_eq!(p.encrypt_deterministic(&"x".repeat(20)).unwrap().len(), 68);
        // ENC: + base64(12 nonce + 32 + 16 tag) = 4 + 80
        assert_eq!(p.encrypt(&"x".repeat(20)).unwrap().len(), 84);
        // Lengths 0..=15 all pad to one block, so they store the same size.
        let one = p.encrypt_deterministic("MALE").unwrap().len();
        assert_eq!(p.encrypt_deterministic("FEMALE").unwrap().len(), one);
        assert_eq!(p.encrypt_deterministic("").unwrap().len(), one);
        assert_eq!(
            p.encrypt("MALE").unwrap().len(),
            p.encrypt("FEMALE").unwrap().len()
        );
        // A 16-byte value gets a full block of padding.
        assert_eq!(p.encrypt_deterministic(&"x".repeat(16)).unwrap().len(), 68);
    }

    #[test]
    fn test_padding_round_trip_at_block_edges() {
        let p = provider();
        for n in [0, 1, 15, 16, 17, 31, 32, 33] {
            let s = "y".repeat(n);
            assert_eq!(p.decrypt(&p.encrypt(&s).unwrap()).unwrap(), s, "len {n}");
            let d = p.encrypt_deterministic(&s).unwrap();
            assert_eq!(p.decrypt_deterministic(&d).unwrap(), s, "len {n}");
        }
    }

    #[test]
    fn test_unpad_rejects_bad_padding() {
        assert!(PqEncryption::unpad(vec![]).is_err());
        assert!(PqEncryption::unpad(vec![b'a'; 16]).is_err()); // pad byte 0x61 > 16
        assert!(PqEncryption::unpad([vec![b'a'; 15], vec![0]].concat()).is_err());
        assert!(PqEncryption::unpad([vec![b'a'; 14], vec![1, 2]].concat()).is_err());
        assert_eq!(
            PqEncryption::unpad([b"ab".to_vec(), vec![14; 14]].concat()).unwrap(),
            b"ab"
        );
    }

    /// Fixed-key known answers: pin both field formats, so a format change
    /// (which would orphan stored data) fails these tests.
    #[test]
    fn test_known_answers() {
        let p = fixed_key_provider();
        assert_eq!(
            p.encrypt_deterministic("John Smith").unwrap(),
            KNOWN_DETERMINISTIC
        );
        assert_eq!(
            p.decrypt_deterministic(KNOWN_DETERMINISTIC).unwrap(),
            "John Smith"
        );
        assert_eq!(p.decrypt(KNOWN_RANDOMIZED).unwrap(), "John Smith");
        assert_eq!(p.signature(), KNOWN_SIGNATURE);
    }

    const KNOWN_DETERMINISTIC: &str = "ENC:8+eIe77y7LU1rNJTre6/IKZR41FIM4tFzSmfZekDkJ4=";
    const KNOWN_RANDOMIZED: &str =
        "ENC:hDYEE3WSj16LYqM+S0UyEdICVaO8wGKBB5pmMExuaH0nopm/y9T5Imdvd/s=";
    const KNOWN_SIGNATURE: &str = "GCMSIV_MLKEM1024_64a585af";

    #[test]
    fn test_modes_do_not_cross_decrypt() {
        let p = provider();
        let d = p.encrypt_deterministic("John Smith").unwrap();
        let r = p.encrypt("John Smith").unwrap();
        assert!(p.decrypt(&d).is_err());
        assert!(p.decrypt_deterministic(&r).is_err());
    }

    #[test]
    fn test_other_key_cannot_decrypt() {
        let a = provider();
        let b = provider();
        assert!(
            b.decrypt_deterministic(&a.encrypt_deterministic("x").unwrap())
                .is_err()
        );
        assert!(b.decrypt(&a.encrypt("x").unwrap()).is_err());
    }

    #[test]
    fn test_tamper_detected() {
        let p = provider();
        let enc = p.encrypt("John Smith").unwrap();
        let mut raw = general_purpose::STANDARD.decode(&enc[4..]).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let bad = PqEncryption::encode(&raw);
        assert!(matches!(
            p.decrypt(&bad),
            Err(EncryptionError::DecryptionFailed { .. })
        ));
    }

    #[test]
    fn test_empty_and_malformed_input_rejected() {
        let p = provider();
        // The empty marker is not a valid ciphertext in either mode.
        assert!(p.decrypt("ENC:").is_err());
        assert!(p.decrypt_deterministic("ENC:").is_err());
        assert_ne!(p.encrypt("").unwrap(), "ENC:");
        assert!(p.decrypt("no-prefix").is_err());
        assert!(p.decrypt("ENC:!!!notbase64").is_err());
        assert!(p.decrypt("ENC:AAAA").is_err());
        assert!(p.decrypt_deterministic("ENC:AAAA").is_err());
    }

    #[test]
    fn test_not_initialized_and_close() {
        let p = PqEncryption::new();
        assert!(matches!(
            p.encrypt("x"),
            Err(EncryptionError::NotInitialized)
        ));
        let mut p = provider();
        p.close().unwrap();
        assert!(matches!(
            p.encrypt_deterministic("x"),
            Err(EncryptionError::NotInitialized)
        ));
        assert_eq!(p.signature(), "");
    }

    #[test]
    fn test_init_validation() {
        let (seed, ek) = generate_keypair().unwrap();
        let wrapped = to_hex(&wrap_data_key(&ek, &generate_data_key()).unwrap());
        let seed = to_hex(&seed);
        let mut p = PqEncryption::new();
        assert!(p.init_with_hex(&seed[2..], &wrapped).is_err());
        assert!(p.init_with_hex(&seed, &wrapped[2..]).is_err());
        assert!(p.init_with_hex("zz", &wrapped).is_err());
        let (other_seed, _) = generate_keypair().unwrap();
        assert!(p.init_with_hex(&to_hex(&other_seed), &wrapped).is_err());
        assert!(p.init_with_hex(&seed, &wrapped).is_ok());
    }

    #[test]
    fn test_signature_identifies_data_key() {
        let a = provider();
        let b = provider();
        let sig = a.signature();
        assert_eq!(sig.len(), SIGNATURE_PREFIX.len() + KEY_CHECK_HEX_LEN);
        assert!(sig.len() <= MAX_SIGNATURE_LEN);
        assert!(sig.starts_with(SIGNATURE_PREFIX));
        assert!(a.validate_signature(sig).is_ok());
        assert_ne!(sig, b.signature(), "different data keys, same signature");
        assert!(matches!(
            a.validate_signature(b.signature()),
            Err(EncryptionError::InvalidSignature { .. })
        ));
        assert!(a.validate_signature("AES256_CBC_v1.0").is_err());
        assert!(PqEncryption::new().validate_signature("").is_err());
    }
}
