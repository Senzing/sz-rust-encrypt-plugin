//! # Senzing Encryption Plugin Common Library
//!
//! The interface between Senzing V5 and an encryption plugin
//! (`session_interface`), and what the example plugins share.

pub mod errors;
pub mod hex;
pub mod key_ring;
#[cfg(feature = "session-cipher")]
pub mod session_cipher;
pub mod session_interface;

pub use errors::{EncryptionError, Result};
pub use hex::{SecretBytes, decode_hex_key, decode_hex_secret};
pub use key_ring::KeyRing;
pub use session_interface::{
    CParameterList, CParameterTuple, OutputFormat, SessionEncryption, SessionSettings,
};
