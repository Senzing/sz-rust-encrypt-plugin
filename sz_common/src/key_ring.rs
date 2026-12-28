//! Value keys that can be replaced while a repository is in use.
//!
//! Each stored value starts with the ID of the key it was written with. New
//! values use the current key; earlier keys stay in the settings, for reading
//! only, until every value written with them has been rewritten.

use crate::errors::{EncryptionError, Result};
use crate::session_interface::SessionSettings;

/// ID (0-255, default 0) of the key new values are written with.
pub const SETTING_KEY_ID: &str = "ENCRYPTION_KEY_ID";
/// Earlier keys, for reading: `id:key,id:key`.
pub const SETTING_PREVIOUS_KEYS: &str = "ENCRYPTION_PREVIOUS_KEYS";

/// The current value key and the earlier ones.
pub struct KeyRing<K> {
    current_id: u8,
    keys: Vec<(u8, K)>,
}

impl<K> KeyRing<K> {
    /// `current` under `ENCRYPTION_KEY_ID`, plus each key of
    /// `ENCRYPTION_PREVIOUS_KEYS` made by `parse`.
    pub fn from_settings(
        settings: &SessionSettings,
        current: K,
        mut parse: impl FnMut(&str) -> Result<K>,
    ) -> Result<Self> {
        let current_id = match settings.get(SETTING_KEY_ID) {
            Some(id) => parse_id(id, SETTING_KEY_ID)?,
            None => 0,
        };
        let mut keys = vec![(current_id, current)];
        for entry in settings
            .get(SETTING_PREVIOUS_KEYS)
            .into_iter()
            .flat_map(|list| list.split(','))
        {
            // Not quoted in the error: it holds a key.
            let (id, key) = entry
                .split_once(':')
                .ok_or_else(|| failed(format!("{SETTING_PREVIOUS_KEYS} must be id:key,id:key")))?;
            let id = parse_id(id, SETTING_PREVIOUS_KEYS)?;
            if keys.iter().any(|(known, _)| *known == id) {
                return Err(failed(format!("key ID {id} is used for two keys")));
            }
            keys.push((id, parse(key.trim())?));
        }
        Ok(Self { current_id, keys })
    }

    /// The key new values are written with, and its ID.
    pub fn current(&self) -> (u8, &K) {
        (self.current_id, &self.keys[0].1)
    }

    /// Every key, the current one first.
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.keys.iter().map(|(_, key)| key)
    }

    /// Splits a stored value into its key and the rest.
    pub fn key_of<'a>(&self, stored: &'a [u8]) -> Result<(u8, &K, &'a [u8])> {
        let (&id, rest) =
            stored
                .split_first()
                .ok_or_else(|| EncryptionError::DecryptionFailed {
                    message: "the value is empty".to_string(),
                })?;
        self.keys
            .iter()
            .find(|(known, _)| *known == id)
            .map(|(_, key)| (id, key, rest))
            .ok_or_else(|| EncryptionError::DecryptionFailed {
                message: format!("no key with ID {id} is configured"),
            })
    }
}

fn failed(message: String) -> EncryptionError {
    EncryptionError::InitializationFailed { message }
}

fn parse_id(id: &str, setting: &str) -> Result<u8> {
    id.trim().parse().map_err(|_| {
        failed(format!(
            "a key ID in {setting} is not a number from 0 to 255"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring(pairs: &[(&str, &str)]) -> Result<KeyRing<String>> {
        let settings = SessionSettings::from_pairs(pairs.iter().copied());
        KeyRing::from_settings(&settings, "now".to_string(), |key| Ok(key.to_string()))
    }

    #[test]
    fn picks_the_key_by_its_id() {
        let ring = ring(&[
            (SETTING_KEY_ID, "7"),
            (SETTING_PREVIOUS_KEYS, "0:old, 3:older"),
        ])
        .unwrap();
        assert_eq!(ring.current(), (7, &"now".to_string()));
        assert_eq!(ring.key_of(&[3, 9]).unwrap().1, "older");
        assert_eq!(ring.key_of(&[0]).unwrap().1, "old");
        assert!(matches!(
            ring.key_of(&[4]),
            Err(EncryptionError::DecryptionFailed { .. })
        ));
        assert!(ring.key_of(&[]).is_err());
    }

    #[test]
    fn refuses_bad_lists_without_quoting_them() {
        for list in [
            "secret",
            "256:secret",
            "x:secret",
            "0:secret",
            "1:secret,1:secret",
        ] {
            let error = ring(&[(SETTING_PREVIOUS_KEYS, list)]).err().unwrap();
            assert!(!error.to_string().contains("secret"), "{list}: {error}");
        }
    }
}
