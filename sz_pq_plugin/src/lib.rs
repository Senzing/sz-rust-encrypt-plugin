//! # Senzing Post-Quantum Encryption Plugin
//!
//! Field data is encrypted with AES-256-GCM-SIV (RFC 8452). AES-256 keeps
//! roughly 128-bit security against Grover's algorithm, so it is quantum-safe
//! for data at rest. The keys are delivered wrapped with ML-KEM-1024 (FIPS
//! 203), so they never travel or rest in the clear and their wrapping is not
//! exposed to a quantum attack on RSA or elliptic curves.

pub mod key_wrap;
mod pq_session;

pub use pq_session::{PqSession, SIGNATURE_PREFIX};

/// Longest signature the engine can store (`SYS_VARS.VAR_VALUE VARCHAR(25)`).
pub const MAX_SIGNATURE_LEN: usize = 25;
