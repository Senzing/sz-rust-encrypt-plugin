//! The dummy plugin's per-session form. Not encryption: for tests only.
//!
//! `ENCRYPTION_KEY` (hex) is XORed over the data; empty means passthrough. The
//! output starts with a mark for its mode, so a test sees a value that was
//! never encrypted, or that was written by the other mode.

use sz_common::{EncryptionError, Result, SessionEncryption, SessionSettings, parse_hex_string};
use zeroize::Zeroizing;

/// Not the original interface's signature: its values look different.
const SIGNATURE: &str = "DUMMY_XOR_v2.0";
const VALUE_MARK: &[u8] = b"ENC:";
const DETERMINISTIC_MARK: &[u8] = b"DET:";

pub struct DummySession {
    key: Zeroizing<Vec<u8>>,
}

impl DummySession {
    fn xor(&self, data: &[u8]) -> impl Iterator<Item = u8> {
        let key = &self.key;
        data.iter()
            .enumerate()
            .map(move |(i, byte)| match key.len() {
                0 => *byte,
                len => byte ^ key[i % len],
            })
    }

    fn seal(&self, mark: &[u8], plaintext: &[u8]) -> Vec<u8> {
        mark.iter().copied().chain(self.xor(plaintext)).collect()
    }

    fn open_sealed(&self, mark: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        ciphertext
            .strip_prefix(mark)
            .map(|data| self.xor(data).collect())
            .ok_or_else(|| EncryptionError::DecryptionFailed {
                message: "the value was not written by this mode of the dummy plugin".to_string(),
            })
    }
}

impl SessionEncryption for DummySession {
    fn open(settings: &SessionSettings) -> Result<Self> {
        let key = match settings.get("ENCRYPTION_KEY") {
            Some(hex) => parse_hex_string(hex, "ENCRYPTION_KEY")?,
            None => Vec::new(),
        };
        Ok(Self {
            key: Zeroizing::new(key),
        })
    }

    fn signature(&self) -> &str {
        SIGNATURE
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        Ok(self.seal(VALUE_MARK, plaintext))
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.open_sealed(VALUE_MARK, ciphertext)
    }

    fn encrypt_deterministic(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        Ok(self.seal(DETERMINISTIC_MARK, plaintext))
    }

    fn decrypt_deterministic(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.open_sealed(DETERMINISTIC_MARK, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_tells_the_modes_apart() {
        for key in ["", "0a0b"] {
            let plugin =
                DummySession::open(&SessionSettings::from_pairs([("ENCRYPTION_KEY", key)]))
                    .unwrap();
            let data = [0, 0xFF, b'a'];
            let value = plugin.encrypt(&data).unwrap();
            let hash = plugin.encrypt_deterministic(&data).unwrap();
            assert_eq!(plugin.decrypt(&value).unwrap(), data);
            assert_eq!(plugin.decrypt_deterministic(&hash).unwrap(), data);
            assert!(plugin.decrypt(&hash).is_err());
            assert!(plugin.decrypt(&data).is_err(), "never encrypted");
        }
    }
}
