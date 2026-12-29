//! Error handling for the encryption plugin.
//!
//! This module defines the comprehensive error types used throughout the plugin,
//! providing structured error information that can be properly translated to
//! C error codes and messages.

use thiserror::Error;

/// Comprehensive error type for all encryption plugin operations.
///
/// This enum covers all possible error conditions that can occur during
/// plugin operations, from initialization failures to encryption/decryption
/// errors. Each variant includes contextual information to aid in debugging.
#[derive(Error, Debug)]
pub enum EncryptionError {
    /// Buffer provided is too small to hold the result.
    ///
    /// This error occurs when C interface functions are called with output
    /// buffers that are insufficient to hold the encrypted/decrypted data.
    #[error("Buffer too small: required {required}, available {available}")]
    BufferTooSmall {
        /// The number of bytes required for the operation
        required: usize,
        /// The number of bytes available in the provided buffer
        available: usize,
    },

    /// Invalid input data was provided.
    ///
    /// This covers malformed data, null pointers, invalid UTF-8, and other
    /// input validation failures.
    #[error("Invalid input: {message}")]
    InvalidInput {
        /// Detailed description of the input validation failure
        message: String,
    },

    /// Encryption operation failed.
    ///
    /// This indicates a failure in the actual encryption process, such as
    /// cryptographic library errors or invalid encryption parameters.
    #[error("Encryption failed: {message}")]
    EncryptionFailed {
        /// Detailed description of the encryption failure
        message: String,
    },

    /// Decryption operation failed.
    ///
    /// This indicates a failure in the decryption process, such as invalid
    /// ciphertext, wrong keys, or corrupted data.
    #[error("Decryption failed: {message}")]
    DecryptionFailed {
        /// Detailed description of the decryption failure
        message: String,
    },

    /// Plugin initialization failed.
    ///
    /// This error occurs during plugin initialization when configuration
    /// is invalid or required resources cannot be obtained.
    #[error("Initialization failed: {message}")]
    InitializationFailed {
        /// Detailed description of the initialization failure
        message: String,
    },

    /// Plugin has not been properly initialized.
    ///
    /// This error occurs when encryption/decryption operations are attempted
    /// before calling the initialization function.
    #[error("Plugin not initialized")]
    NotInitialized,

    /// Invalid or incompatible encryption signature.
    ///
    /// This occurs when signature validation fails, indicating that the
    /// plugin cannot handle data encrypted by a different implementation.
    /// The text gives only the size: the signature comes from the repository and
    /// could be anything.
    #[error("the stored signature ({length} bytes) belongs to another key or format")]
    InvalidSignature {
        /// The size of the signature that failed validation
        length: usize,
    },

    /// A service the plugin needs, such as a KMS, did not answer.
    ///
    /// Retrying may work.
    #[error("Unavailable: {message}")]
    Unavailable {
        /// What could not be reached
        message: String,
    },

    /// Internal plugin error.
    ///
    /// This covers unexpected errors such as threading issues, memory
    /// allocation failures, or other system-level problems.
    #[error("Internal error: {message}")]
    Internal {
        /// Detailed description of the internal error
        message: String,
    },
}

/// Convenient Result type alias for encryption operations.
///
/// This type alias simplifies function signatures throughout the codebase
/// by providing a default error type for all encryption-related operations.
pub type Result<T> = std::result::Result<T, EncryptionError>;
