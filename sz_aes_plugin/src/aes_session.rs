//! The AES plugin's per-session form: the keys are in the settings, in hex.
//! `ENCRYPTION_KEY` is the value key, `ENCRYPTION_HASH_KEY` the hash key.
//! `sz_common::session_cipher` has the format, AES-256-GCM-SIV. The original
//! interface keeps AES-256-CBC, which cannot always tell a wrong key.

use sz_common::session_cipher::{SESSION_KEY_LEN, SessionCipher, SessionKey};
use sz_common::{EncryptionError, Result, SessionSettings, parse_hex_string};
use zeroize::Zeroizing;

/// The hash key's check value follows.
pub const AES_SESSION_SIGNATURE_PREFIX: &str = "AES256GCMSIV_v2_";

pub struct AesSession(SessionCipher);

fn parse_key(hex: &str, setting: &str) -> Result<SessionKey> {
    let bytes = Zeroizing::new(parse_hex_string(hex, setting)?);
    let mut key = SessionKey::default();
    if bytes.len() != SESSION_KEY_LEN {
        return Err(EncryptionError::InitializationFailed {
            message: format!("{setting} must be {} hex characters", SESSION_KEY_LEN * 2),
        });
    }
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn open(settings: &SessionSettings) -> Result<SessionCipher> {
    SessionCipher::from_settings(
        settings,
        AES_SESSION_SIGNATURE_PREFIX,
        "ENCRYPTION_KEY",
        parse_key,
    )
}

sz_common::session_cipher_provider!(AesSession, open);

#[cfg(test)]
mod tests {
    use super::*;
    use sz_common::SessionEncryption;

    fn hex(byte: u8) -> String {
        format!("{byte:02x}").repeat(SESSION_KEY_LEN)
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
    fn round_trips_bytes_at_their_exact_length() {
        let plugin = open(1, 2, &[]).unwrap();
        for len in [0, 1, 16, 100_000] {
            let data = vec![0xFF; len];
            let value = plugin.encrypt(&data).unwrap();
            assert_eq!(value.len(), len + 29, "key ID, nonce and tag");
            assert_eq!(plugin.decrypt(&value).unwrap(), data);
            let hash = plugin.encrypt_deterministic(&data).unwrap();
            assert_eq!(hash.len(), len + 16);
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

    /// Stored data depends on these bytes: a change here breaks repositories.
    #[test]
    fn the_stored_format_never_changes() {
        let plugin = open(1, 2, &[]).unwrap();
        assert_eq!(plugin.signature(), "AES256GCMSIV_v2_d48baca6");
        assert_eq!(
            plugin.encrypt_deterministic(b"data").unwrap(),
            parse_hex_string("6b4cd0841078caa543c61fe8e043c817cd861cfc", "pinned").unwrap()
        );
        let value = parse_hex_string(
            "00456903d5146aa4050b2624d682815a7f908f5b8bf477c4d51e0ec765873979ac",
            "pinned",
        )
        .unwrap();
        assert_eq!(plugin.decrypt(&value).unwrap(), b"data");
    }

    #[test]
    fn a_wrong_key_is_always_reported() {
        let plugin = open(1, 2, &[]).unwrap();
        // The value key was replaced, but its ID was not.
        let same_id = open(3, 2, &[]).unwrap();
        for _ in 0..2_000 {
            let value = plugin.encrypt(b"data").unwrap();
            assert!(same_id.decrypt(&value).is_err());
        }
        let other_hash_key = open(1, 4, &[]).unwrap();
        assert!(
            other_hash_key
                .validate_signature(plugin.signature())
                .is_err()
        );
        assert!(same_id.validate_signature(plugin.signature()).is_ok());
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
        assert!(
            open(1, 2, &[("ENCRYPTION_PREVIOUS_KEYS", &previous)]).is_err(),
            "an earlier value key is the hash key"
        );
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
