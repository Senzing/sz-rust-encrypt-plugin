//! The post-quantum plugin's per-session form: every key is wrapped with
//! ML-KEM-1024. `sz_common::session_cipher` has the format, AES-256-GCM-SIV.
//!
//! Settings: `ENCRYPTION_KEY` is the decapsulation key seed that unwraps
//! `ENCRYPTION_WRAPPED_KEY` (the value key), `ENCRYPTION_HASH_KEY` (the hash
//! key) and the keys of `ENCRYPTION_PREVIOUS_KEYS`; all hex. The hash key can
//! never change, but it can be wrapped again (`rewrap_data_key`).

use crate::key_wrap::{DECAP_SEED_LEN, WRAPPED_KEY_LEN, decode_hex_secret, unwrap_data_key};
use sz_common::session_cipher::{SessionCipher, SessionKey};
use sz_common::{EncryptionError as Error, Result, SessionSettings};

/// The hash key's check value follows.
pub const SESSION_SIGNATURE_PREFIX: &str = "GCMSIV_MLKEM_v2_";

pub struct PqSession(SessionCipher);

fn open(settings: &SessionSettings) -> Result<SessionCipher> {
    let decode = |hex: &str, setting: &str, len: usize| {
        let bytes = decode_hex_secret(hex, setting)?;
        if bytes.len() != len {
            return Err(Error::InitializationFailed {
                message: format!("{setting} must be {} hex characters", len * 2),
            });
        }
        Ok(bytes)
    };
    let seed = decode(
        settings.require("ENCRYPTION_KEY")?,
        "ENCRYPTION_KEY",
        DECAP_SEED_LEN,
    )?;
    let unwrap = |hex: &str, setting: &str| -> Result<SessionKey> {
        unwrap_data_key(&seed, &decode(hex, setting, WRAPPED_KEY_LEN)?)
    };
    SessionCipher::from_settings(
        settings,
        SESSION_SIGNATURE_PREFIX,
        "ENCRYPTION_WRAPPED_KEY",
        unwrap,
    )
}

sz_common::session_cipher_provider!(PqSession, open);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_SIGNATURE_LEN;
    use crate::key_wrap::{
        generate_data_key, generate_keypair, rewrap_data_key, to_hex, wrap_data_key,
    };

    use sz_common::{EncryptionError, SessionEncryption};
    use zeroize::Zeroizing;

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
