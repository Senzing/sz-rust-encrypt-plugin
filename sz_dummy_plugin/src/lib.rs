//! # Senzing Dummy Encryption Plugin
//!
//! Not encryption: for tests only.
//!
//! `ENCRYPTION_KEY` (hex) is XORed over the data, and the output is binary.
//! Without a key the data stays readable, so a test can compare what is
//! stored: it is copied, but `%` and every byte that is not printable ASCII
//! become `%` and two hex digits, so the output is always ASCII.
//!
//! The output starts with a mark for the kind of call, so a test sees a value
//! that was never encrypted, or that was written by the other call.

use sz_common::{
    EncryptionError, OutputFormat, Result, SessionEncryption, SessionSettings, decode_hex_secret,
};
use zeroize::Zeroizing;

const SIGNATURE: &str = "DUMMY_XOR_v2.0";
const VALUE_MARK: &[u8] = b"ENC:";
const DETERMINISTIC_MARK: &[u8] = b"DET:";
const ESCAPE: u8 = b'%';

pub struct DummySession {
    /// `None` without a key.
    key: Option<Zeroizing<Vec<u8>>>,
}

fn xor(key: &[u8], data: &[u8]) -> Vec<u8> {
    data.iter()
        .zip(key.iter().cycle())
        .map(|(byte, key)| byte ^ key)
        .collect()
}

fn escape(data: &[u8]) -> Vec<u8> {
    data.iter().fold(Vec::new(), |mut text, &byte| {
        match byte {
            ESCAPE | 0..=0x1F | 0x7F..=0xFF => {
                text.extend_from_slice(format!("%{byte:02X}").as_bytes());
            }
            _ => text.push(byte),
        }
        text
    })
}

/// `None` when `text` is not the output of `escape`.
fn unescape(text: &[u8]) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    let mut rest = text;
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        if byte != ESCAPE {
            data.push(byte);
            continue;
        }
        let (digits, after) = rest.split_first_chunk::<2>()?;
        data.push(u8::from_str_radix(str::from_utf8(digits).ok()?, 16).ok()?);
        rest = after;
    }
    Some(data)
}

impl DummySession {
    fn seal(&self, mark: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let data = match &self.key {
            Some(key) => xor(key, plaintext),
            None => escape(plaintext),
        };
        [mark, &data].concat()
    }

    fn open_sealed(&self, mark: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        ciphertext
            .strip_prefix(mark)
            .and_then(|data| match &self.key {
                Some(key) => Some(xor(key, data)),
                None => unescape(data),
            })
            .ok_or_else(|| EncryptionError::DecryptionFailed {
                message: "the value was not written by this mode of the dummy plugin".to_string(),
            })
    }
}

impl SessionEncryption for DummySession {
    fn open(settings: &SessionSettings) -> Result<Self> {
        const SETTING: &str = "ENCRYPTION_KEY";
        let key = settings
            .get(SETTING)
            .map(|hex| decode_hex_secret(hex, SETTING))
            .transpose()?;
        Ok(Self { key })
    }

    fn signature(&self) -> &str {
        SIGNATURE
    }

    fn output_format(&self) -> OutputFormat {
        match self.key {
            Some(_) => OutputFormat::Binary,
            None => OutputFormat::Ascii,
        }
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

sz_common::declare_session_interface!(DummySession);

#[cfg(test)]
mod tests {
    use super::*;

    fn open(key: &str) -> DummySession {
        DummySession::open(&SessionSettings::from_pairs([("ENCRYPTION_KEY", key)])).unwrap()
    }

    #[test]
    fn round_trips_and_tells_the_modes_apart() {
        for key in ["", "0a0b"] {
            let plugin = open(key);
            let data: Vec<u8> = (0..=255).collect();
            let value = plugin.encrypt(&data).unwrap();
            let hash = plugin.encrypt_deterministic(&data).unwrap();
            assert_eq!(plugin.decrypt(&value).unwrap(), data);
            assert_eq!(plugin.decrypt_deterministic(&hash).unwrap(), data);
            assert!(plugin.decrypt(&hash).is_err());
            assert!(plugin.decrypt(&data).is_err(), "never encrypted");
        }
    }

    #[test]
    fn without_a_key_the_text_is_readable_ascii() {
        let plugin = open("");
        assert_eq!(plugin.output_format(), OutputFormat::Ascii);
        assert_eq!(
            plugin.encrypt("{\"F\":\"5% Zoë\"}".as_bytes()).unwrap(),
            b"ENC:{\"F\":\"5%25 Zo%C3%AB\"}"
        );
        let all = plugin.encrypt(&(0..=255).collect::<Vec<u8>>()).unwrap();
        assert!(all.iter().all(|byte| (0x20..=0x7E).contains(byte)));
        for damaged in ["ENC:%", "ENC:%4", "ENC:%zz", "ENC:%é"] {
            assert!(plugin.decrypt(damaged.as_bytes()).is_err(), "{damaged}");
        }
        assert_eq!(open("0a").output_format(), OutputFormat::Binary);
    }
}
