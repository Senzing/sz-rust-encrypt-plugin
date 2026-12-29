//! Hex decoding for keys: no unwiped copy, and no error that quotes the value.

use crate::errors::{EncryptionError, Result};
use zeroize::Zeroizing;

/// Fixed-size secret on the heap, so moves copy only the pointer; wiped on drop.
pub type SecretBytes<const N: usize> = Box<Zeroizing<[u8; N]>>;

fn init_error(message: String) -> EncryptionError {
    EncryptionError::InitializationFailed { message }
}

/// Decode hex into an exact-size, wiped-on-drop buffer.
///
/// The buffer never reallocates, so no partial copy is freed without being
/// wiped. Only ASCII hex digits are accepted. `name` labels the value in
/// errors.
pub fn decode_hex_secret(hex: &str, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let digits = hex.as_bytes();
    if digits.is_empty() || digits.len() & 1 != 0 {
        return Err(init_error(format!(
            "{name} must be a non-empty, even number of hex characters"
        )));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
    for pair in digits.as_chunks::<2>().0 {
        let nibble = |c: u8| {
            char::from(c)
                .to_digit(16)
                .ok_or_else(|| init_error(format!("{name} contains a non-hex character")))
        };
        let byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        out.push(u8::try_from(byte).map_err(|_| init_error(format!("{name} is not hex")))?);
    }
    Ok(out)
}

/// Decode a key of exactly `N` bytes.
pub fn decode_hex_key<const N: usize>(hex: &str, name: &str) -> Result<SecretBytes<N>> {
    let bytes = decode_hex_secret(hex, name)?;
    if bytes.len() != N {
        return Err(init_error(format!(
            "{name} must be {} hex characters",
            N * 2
        )));
    }
    let mut key = Box::new(Zeroizing::new([0; N]));
    key.copy_from_slice(&bytes);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_strictly_without_quoting_the_value() {
        assert_eq!(
            *decode_hex_secret("000aFF", "x").unwrap(),
            vec![0x00, 0x0a, 0xff]
        );
        for bad in ["", "abc", "+f", "0g", " 0", "éé"] {
            let err = decode_hex_secret(bad, "SECRET_NAME")
                .unwrap_err()
                .to_string();
            assert!(err.contains("SECRET_NAME"), "{bad}: {err}");
            assert!(bad.is_empty() || !err.contains(bad), "value echoed: {err}");
        }
        let decoded = decode_hex_secret(&"ab".repeat(64), "x").unwrap();
        assert_eq!(
            decoded.capacity(),
            64,
            "buffer must not over-allocate or regrow"
        );
    }

    #[test]
    fn a_key_has_one_length() {
        assert_eq!(**decode_hex_key::<2>("0aff", "x").unwrap(), [0x0a, 0xff]);
        for bad in ["0a", "0aff01"] {
            let err = decode_hex_key::<2>(bad, "SECRET_NAME").err().unwrap();
            assert!(!err.to_string().contains(bad), "{err}");
        }
    }
}
