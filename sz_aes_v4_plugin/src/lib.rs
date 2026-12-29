//! The stored format of the V4 AES example plugin (up to v0.6.1), through the
//! interface of Senzing V5.
//!
//! It shows how to move a V4 plugin to V5 without touching stored data: the
//! key, the output and the signature stay as they were, byte for byte. Only
//! the interface changes, and the key and the IV come from the settings.
//!
//! For a repository that V4 encrypted with that plugin. A new repository
//! should use `sz_aes_plugin`: this format has one fixed IV and no
//! authentication, so equal values look equal, and an edited value is not
//! always noticed.
//!
//! Format: `ENC:` and the standard Base64 of
//! `IV (16) || AES-256-CBC(value, PKCS#7 padding)`. An empty value is `ENC:`.
//! Both kinds of call give the same output. A value is UTF-8 text; what does
//! not decrypt to that is refused, which is how a wrong key is noticed (almost always).

use aes::Aes256;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sz_common::{
    EncryptionError, OutputFormat, Result, SecretBytes, SessionEncryption, SessionSettings,
    decode_hex_key,
};
use zeroize::Zeroizing;

/// The V4 plugin's signature. Repositories hold it, so it can never change.
pub const SIGNATURE: &str = "AES256_CBC_v1.0";
const PREFIX: &[u8] = b"ENC:";
const KEY_LEN: usize = 32;
const BLOCK_LEN: usize = 16;

pub struct AesV4 {
    key: SecretBytes<KEY_LEN>,
    iv: SecretBytes<BLOCK_LEN>,
}

fn not_ours() -> EncryptionError {
    EncryptionError::DecryptionFailed {
        message: "wrong key or corrupted data".to_string(),
    }
}

/// The V4 plugin took one NUL at the end for a terminator.
fn without_terminator(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\0").unwrap_or(bytes)
}

impl SessionEncryption for AesV4 {
    fn open(settings: &SessionSettings) -> Result<Self> {
        let setting = |name| settings.require(name).map(|value| (value, name));
        let (key, name) = setting("ENCRYPTION_KEY")?;
        let key = decode_hex_key(key, name)?;
        let (iv, name) = setting("ENCRYPTION_INITIALIZATION_VECTOR")?;
        let iv = decode_hex_key(iv, name)?;
        Ok(Self { key, iv })
    }

    fn signature(&self) -> &str {
        SIGNATURE
    }

    fn output_format(&self) -> OutputFormat {
        OutputFormat::Ascii
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_deterministic(plaintext)
    }

    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_deterministic(ciphertext)
    }

    fn encrypt_deterministic(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let plaintext = without_terminator(plaintext);
        if std::str::from_utf8(plaintext).is_err() {
            return Err(EncryptionError::InvalidInput {
                message: "the value is not UTF-8".to_string(),
            });
        }
        if plaintext.is_empty() {
            return Ok(PREFIX.to_vec());
        }
        // Its full size from the start, so no copy of the value is left behind.
        let mut sealed = Zeroizing::new(vec![0; BLOCK_LEN + plaintext.len() + BLOCK_LEN]);
        let (iv, data) = sealed.split_at_mut(BLOCK_LEN);
        iv.copy_from_slice(&self.iv[..]);
        data[..plaintext.len()].copy_from_slice(plaintext);
        let size = cbc::Encryptor::<Aes256>::new((&**self.key).into(), (&**self.iv).into())
            .encrypt_padded::<Pkcs7>(data, plaintext.len())
            .map_err(|_| EncryptionError::EncryptionFailed {
                message: "AES-256-CBC encryption failed".to_string(),
            })?
            .len();
        let text = STANDARD.encode(&sealed[..BLOCK_LEN + size]);
        Ok([PREFIX, text.as_bytes()].concat())
    }

    fn decrypt_deterministic(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let text = without_terminator(ciphertext)
            .strip_prefix(PREFIX)
            .ok_or_else(not_ours)?;
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let mut sealed = Zeroizing::new(STANDARD.decode(text).map_err(|_| not_ours())?);
        let (iv, data) = sealed
            .split_first_chunk_mut::<BLOCK_LEN>()
            .ok_or_else(not_ours)?;
        cbc::Decryptor::<Aes256>::new((&**self.key).into(), (&*iv).into())
            .decrypt_padded::<Pkcs7>(data)
            .ok()
            .filter(|value| std::str::from_utf8(value).is_ok())
            .map(<[u8]>::to_vec)
            .ok_or_else(not_ours)
    }
}

sz_common::declare_session_interface!(AesV4);

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const IV: &str = "fedcba9876543210fedcba9876543210";

    /// Made by the released v0.6.1 plugin, through its C interface, with `KEY`
    /// and `IV`. Both of its encrypt functions gave these.
    const MADE_BY_V0_6_1: [(&str, &str); 6] = [
        ("", "ENC:"),
        ("a", "ENC:/ty6mHZUMhD+3LqYdlQyEBg9/GYHikv7VxL+//rfL4k="),
        (
            "JANE Q SAMPLE",
            "ENC:/ty6mHZUMhD+3LqYdlQyEB+Cb5cUKUIxG3XshWhi1t8=",
        ),
        (
            "exactly 16 bytes",
            "ENC:/ty6mHZUMhD+3LqYdlQyEB64TJpQSSemYSGbEpGwJlmQG6fs9dTQeClWcqVLT3eh",
        ),
        (
            "José Müller 山田太郎",
            "ENC:/ty6mHZUMhD+3LqYdlQyEGOfcXB3ATcnwPnH/feDAuukrmFQFejEP2FV2Y4e4Hmr",
        ),
        (
            r#"{"F1":"0123456789012345678901234567890123456789"}"#,
            "ENC:/ty6mHZUMhD+3LqYdlQyEDCeSTayvnkAvhlB2BpJT6PNrvdZJ63pNnH6PE6AJ3tMttp3sb7fv3QUGXBhQ727O6cs7ZW74nHZu4g0+ppSxp0=",
        ),
    ];

    fn open(key: &str, iv: &str) -> Result<AesV4> {
        AesV4::open(&SessionSettings::from_pairs([
            ("ENCRYPTION_KEY", key),
            ("ENCRYPTION_INITIALIZATION_VECTOR", iv),
        ]))
    }

    #[test]
    fn stores_exactly_what_v4_stored() {
        let plugin = open(KEY, IV).unwrap();
        assert_eq!(plugin.signature(), "AES256_CBC_v1.0");
        for (plain, stored) in MADE_BY_V0_6_1 {
            let (plain, stored) = (plain.as_bytes(), stored.as_bytes());
            assert_eq!(plugin.encrypt(plain).unwrap(), stored);
            assert_eq!(plugin.encrypt_deterministic(plain).unwrap(), stored);
            assert_eq!(plugin.decrypt(stored).unwrap(), plain);
            assert_eq!(plugin.decrypt_deterministic(stored).unwrap(), plain);
        }
    }

    #[test]
    fn output_is_the_ascii_it_claims_to_be() {
        let plugin = open(KEY, IV).unwrap();
        assert_eq!(plugin.output_format(), OutputFormat::Ascii);
        for len in 0..200 {
            let value = "é".repeat(len);
            let stored = plugin.encrypt(value.as_bytes()).unwrap();
            assert!(stored.iter().all(|byte| (0x20..=0x7E).contains(byte)));
            assert_eq!(plugin.decrypt(&stored).unwrap(), value.as_bytes());
        }
    }

    /// As v0.6.1 did: values are text, and one NUL at the end is no part of them.
    #[test]
    fn takes_the_values_that_v4_took() {
        let plugin = open(KEY, IV).unwrap();
        let (plain, stored) = MADE_BY_V0_6_1[2];
        let with_nul = [plain.as_bytes(), b"\0"].concat();
        assert_eq!(plugin.encrypt(&with_nul).unwrap(), stored.as_bytes());
        assert_eq!(plugin.encrypt(b"\0").unwrap(), b"ENC:");
        assert_eq!(plugin.decrypt(b"ENC:\0").unwrap(), b"");
        let two = [plain.as_bytes(), b"\0\0"].concat();
        assert_eq!(
            plugin.decrypt(&plugin.encrypt(&two).unwrap()).unwrap(),
            with_nul
        );
        let error = plugin.encrypt(b"\xFFx").unwrap_err();
        assert!(matches!(error, EncryptionError::InvalidInput { .. }));
    }

    #[test]
    fn a_value_keeps_its_own_iv() {
        let (_, stored) = MADE_BY_V0_6_1[2];
        let other_iv = open(KEY, &"00".repeat(BLOCK_LEN)).unwrap();
        assert_eq!(
            other_iv.decrypt(stored.as_bytes()).unwrap(),
            b"JANE Q SAMPLE"
        );
        assert_ne!(
            other_iv.encrypt(b"JANE Q SAMPLE").unwrap(),
            stored.as_bytes()
        );
    }

    #[test]
    fn refuses_what_is_not_a_value_of_its_key() {
        let plugin = open(KEY, IV).unwrap();
        let other_key = open(&"11".repeat(KEY_LEN), IV).unwrap();
        let mut noticed = 0;
        for i in 0..4096 {
            let stored = plugin.encrypt(format!("value {i}").as_bytes()).unwrap();
            noticed += usize::from(other_key.decrypt(&stored).is_err());
        }
        assert_eq!(noticed, 4096);
        for bad in [
            "",
            "plain",
            "ENC:not base64!",
            "ENC:AAAA",
            "ENC:/ty6mHZUMhD+3LqYdlQyEA==",
        ] {
            let error = plugin.decrypt(bad.as_bytes()).unwrap_err();
            assert!(matches!(error, EncryptionError::DecryptionFailed { .. }));
            assert!(bad.is_empty() || !error.to_string().contains(bad));
        }
        assert!(plugin.validate_signature("DUMMY_XOR_v1.0").is_err());
    }

    #[test]
    fn refuses_bad_settings_without_quoting_them() {
        for (key, iv) in [("", IV), (KEY, ""), ("abcd", IV), (KEY, "abcd"), (IV, KEY)] {
            let error = open(key, iv).err().unwrap().to_string();
            assert!(error.contains("ENCRYPTION_"), "{error}");
            assert!(key.is_empty() || !error.contains(key));
            assert!(iv.is_empty() || !error.contains(iv));
        }
    }
}
