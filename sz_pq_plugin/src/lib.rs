//! # Senzing Post-Quantum Encryption Plugin
//!
//! Field data is padded to 16-byte blocks and encrypted with AES-256-GCM-SIV
//! (RFC 8452). AES-256 keeps roughly 128-bit security against Grover's
//! algorithm, so it is quantum-safe for data at rest. The data key is
//! delivered wrapped with ML-KEM-1024 (FIPS 203), so it never travels or rests
//! in the clear and its wrapping is not exposed to a quantum attack on RSA or
//! elliptic curves.

mod c_interface;
pub mod key_wrap;
mod pq_encryption;
mod pq_session;

pub use c_interface::*;
pub use pq_encryption::{ENV_DECAP_KEY, ENV_WRAPPED_KEY, PqEncryption};
pub use pq_session::PqSession;
pub use sz_common::{EncryptionError, EncryptionProvider, Result};

/// Signature prefix: identifies the on-disk data format. The full signature
/// appends the data key's check value (`key_wrap::KEY_CHECK_HEX_LEN` hex).
pub const SIGNATURE_PREFIX: &str = "GCMSIV_MLKEM1024_";

/// Longest signature the engine can store (`SYS_VARS.VAR_VALUE VARCHAR(25)`).
pub const MAX_SIGNATURE_LEN: usize = 25;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_fits_sys_vars_column() {
        assert!(SIGNATURE_PREFIX.len() + key_wrap::KEY_CHECK_HEX_LEN <= MAX_SIGNATURE_LEN);
    }
}
