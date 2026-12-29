//! The C interface between Senzing V5 and an encryption plugin.
//!
//! `open` takes the session's own settings and returns a handle, and every
//! other call names the handle, so sessions with different keys run side by
//! side in one process.
//!
//! A plugin exports one symbol, `SzEncryption_GetApi`, which returns a table
//! of functions. Senzing V5 refuses a plugin that does not export it, such as
//! one with only the eight `G2Encryption_*` functions of V4.
//!
//! Rules of the interface:
//!
//! - Input and output are bytes. NUL is allowed, and neither side adds a
//!   terminator. What the output looks like is the plugin's choice.
//! - `output_format` says whether the output is always printable ASCII. An
//!   engine that stores text stores such output as it is and encodes any other;
//!   it refuses output that is not what the plugin said.
//! - When the output buffer is too small, the call returns
//!   `SZ_ENCRYPTION___OUTPUT_BUFFER_SIZE_ERROR`, sets `*result_size` to the size
//!   needed and writes nothing.
//! - Any call may run on any thread at any time, also several on one handle.
//! - A handle is never reused: after `close` it is refused.
//! - Error text never contains the input, the output or a key.

use crate::errors::{EncryptionError, Result};
use std::collections::HashMap;
use std::ffi::CStr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, PoisonError, RwLock};
use zeroize::Zeroizing;

/// Version of the plugin interface.
pub const SZ_ENCRYPTION_ABI_VERSION: u32 = 3;

/// The call succeeded.
pub const SZ_ENCRYPTION___SUCCESS: i64 = 0;
/// Any failure without a code of its own.
pub const SZ_ENCRYPTION___ERROR: i64 = -1;
/// The output buffer is too small; `*result_size` holds the size needed.
pub const SZ_ENCRYPTION___OUTPUT_BUFFER_SIZE_ERROR: i64 = -5;
/// The plugin cannot go on, or the handle is not open.
pub const SZ_ENCRYPTION___CRITICAL_ERROR: i64 = -20;
/// The signature belongs to another key or format.
pub const SZ_ENCRYPTION___FAILED_SIGNATURE_VALIDATION: i64 = -30;
/// The data does not decrypt: it is corrupt or was written with another key.
pub const SZ_ENCRYPTION___CANNOT_DECRYPT: i64 = -40;
/// A service the plugin needs (such as a KMS) did not answer; retrying may work.
pub const SZ_ENCRYPTION___UNAVAILABLE: i64 = -50;

/// The output can be any bytes.
pub const SZ_ENCRYPTION_OUTPUT___BINARY: u32 = 0;
/// Every byte of the output is printable ASCII, 0x20 to 0x7E.
pub const SZ_ENCRYPTION_OUTPUT___ASCII: u32 = 1;

/// One setting of a session: a name and a value, NUL-terminated.
#[repr(C)]
pub struct CParameterTuple {
    pub param_name: *const libc::c_char,
    pub param_value: *const libc::c_char,
}

/// The settings of a session.
#[repr(C)]
pub struct CParameterList {
    pub param_tuples: *mut CParameterTuple,
    pub num_parameters: libc::size_t,
}

#[allow(non_camel_case_types)]
pub type SzEncryptionOpenFuncPtr = Option<
    unsafe extern "C" fn(
        settings: *const CParameterList,
        handle: *mut u64,
        error: *mut libc::c_char,
        max_error_size: libc::size_t,
        error_size: *mut libc::size_t,
    ) -> i64,
>;

#[allow(non_camel_case_types)]
pub type SzEncryptionCloseFuncPtr = Option<
    unsafe extern "C" fn(
        handle: u64,
        error: *mut libc::c_char,
        max_error_size: libc::size_t,
        error_size: *mut libc::size_t,
    ) -> i64,
>;

#[allow(non_camel_case_types)]
pub type SzEncryptionSignatureFuncPtr = Option<
    unsafe extern "C" fn(
        handle: u64,
        signature: *mut u8,
        max_signature_size: libc::size_t,
        signature_size: *mut libc::size_t,
        error: *mut libc::c_char,
        max_error_size: libc::size_t,
        error_size: *mut libc::size_t,
    ) -> i64,
>;

#[allow(non_camel_case_types)]
pub type SzEncryptionValidateSignatureFuncPtr = Option<
    unsafe extern "C" fn(
        handle: u64,
        signature: *const u8,
        signature_size: libc::size_t,
        error: *mut libc::c_char,
        max_error_size: libc::size_t,
        error_size: *mut libc::size_t,
    ) -> i64,
>;

/// `encrypt`, `decrypt` and their deterministic forms.
#[allow(non_camel_case_types)]
pub type SzEncryptionTransformFuncPtr = Option<
    unsafe extern "C" fn(
        handle: u64,
        input: *const u8,
        input_size: libc::size_t,
        result: *mut u8,
        max_result_size: libc::size_t,
        result_size: *mut libc::size_t,
        error: *mut libc::c_char,
        max_error_size: libc::size_t,
        error_size: *mut libc::size_t,
    ) -> i64,
>;

/// Writes `SZ_ENCRYPTION_OUTPUT___BINARY` or `SZ_ENCRYPTION_OUTPUT___ASCII`: what
/// both encrypt calls of this handle return. It cannot change while a repository
/// exists.
#[allow(non_camel_case_types)]
pub type SzEncryptionOutputFormatFuncPtr = Option<
    unsafe extern "C" fn(
        handle: u64,
        format: *mut u32,
        error: *mut libc::c_char,
        max_error_size: libc::size_t,
        error_size: *mut libc::size_t,
    ) -> i64,
>;

/// The table `SzEncryption_GetApi` returns. It lives as long as the library is
/// loaded. A later version only adds members at the end, so a caller may use a
/// table whose `abi_version` is higher than its own; `struct_size` says how many
/// members there are. `decrypt_deterministic` may be NULL, for a plugin whose
/// deterministic output cannot be reversed; no other member may.
#[repr(C)]
pub struct SzEncryptionPluginApi {
    pub struct_size: libc::size_t,
    pub abi_version: u32,
    pub open: SzEncryptionOpenFuncPtr,
    pub close: SzEncryptionCloseFuncPtr,
    pub signature: SzEncryptionSignatureFuncPtr,
    pub validate_signature: SzEncryptionValidateSignatureFuncPtr,
    pub encrypt: SzEncryptionTransformFuncPtr,
    pub decrypt: SzEncryptionTransformFuncPtr,
    pub encrypt_deterministic: SzEncryptionTransformFuncPtr,
    pub decrypt_deterministic: SzEncryptionTransformFuncPtr,
    pub output_format: SzEncryptionOutputFormatFuncPtr,
}

/// `SzEncryption_GetApi`: the table for an engine that supports interface
/// versions up to `engine_version`, or NULL when the plugin has none that old.
#[allow(non_camel_case_types)]
pub type SzEncryptionGetApiFuncPtr =
    Option<unsafe extern "C" fn(engine_version: u32) -> *const SzEncryptionPluginApi>;

/// The settings one session opened the plugin with (its `DATA_ENCRYPTION`
/// group). The copy is cleared when dropped.
pub struct SessionSettings {
    values: HashMap<String, Zeroizing<String>>,
}

impl SessionSettings {
    /// Settings from name and value pairs.
    pub fn from_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        Self {
            values: pairs
                .into_iter()
                .map(|(name, value)| (name.to_string(), Zeroizing::new(value.to_string())))
                .collect(),
        }
    }

    /// The value of `name`, or `None` when it is absent or empty.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values
            .get(name)
            .map(|value| value.as_str())
            .filter(|value| !value.is_empty())
    }

    /// The value of `name`; an error naming the setting when it is absent or empty.
    pub fn require(&self, name: &str) -> Result<&str> {
        self.get(name)
            .ok_or_else(|| EncryptionError::InitializationFailed {
                message: format!("the DATA_ENCRYPTION setting {name} is required"),
            })
    }

    /// # Safety
    /// `list` must point to a valid parameter list whose names and values are
    /// NUL-terminated strings.
    unsafe fn from_c(list: *const CParameterList) -> Result<Self> {
        let invalid = |message: &str| EncryptionError::InvalidInput {
            message: message.to_string(),
        };
        // SAFETY: the caller guarantees a valid list, or null.
        let list = unsafe { list.as_ref() }.ok_or_else(|| invalid("no settings were passed"))?;
        let mut values = HashMap::new();
        if list.num_parameters > 0 {
            if list.param_tuples.is_null() {
                return Err(invalid("the settings list is null"));
            }
            // SAFETY: the caller guarantees `num_parameters` tuples.
            let tuples =
                unsafe { std::slice::from_raw_parts(list.param_tuples, list.num_parameters) };
            for tuple in tuples {
                if tuple.param_name.is_null() || tuple.param_value.is_null() {
                    return Err(invalid("a setting has a null name or value"));
                }
                // SAFETY: both are non-null, NUL-terminated strings.
                let (name, value) = unsafe {
                    (
                        CStr::from_ptr(tuple.param_name),
                        CStr::from_ptr(tuple.param_value),
                    )
                };
                let name = name
                    .to_str()
                    .map_err(|_| invalid("a setting name is not UTF-8"))?;
                // The value is not quoted: it may be a key.
                let value = value
                    .to_str()
                    .map_err(|_| invalid(&format!("the setting {name} is not UTF-8")))?;
                values.insert(name.to_string(), Zeroizing::new(value.to_string()));
            }
        }
        Ok(Self { values })
    }
}

/// What the encrypt calls of a session return.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum OutputFormat {
    /// Any bytes.
    Binary = SZ_ENCRYPTION_OUTPUT___BINARY,
    /// Printable ASCII only, 0x20 to 0x7E.
    Ascii = SZ_ENCRYPTION_OUTPUT___ASCII,
}

/// An encryption provider opened by one session, holding that session's keys.
///
/// The keys must be cleared when the value is dropped.
pub trait SessionEncryption: Send + Sync + Sized + 'static {
    /// Open the provider with a session's settings. Never read keys from the
    /// environment: it is shared by every session of the process.
    fn open(settings: &SessionSettings) -> Result<Self>;

    /// Identifies the data format and the hash key; at most 25 characters.
    fn signature(&self) -> &str;

    /// Whether data written under `signature` can be read by this provider.
    fn validate_signature(&self, signature: &str) -> Result<()> {
        if signature == self.signature() {
            Ok(())
        } else {
            Err(EncryptionError::InvalidSignature {
                length: signature.len(),
            })
        }
    }

    /// What both encrypt functions return. Say `Ascii` only when no input can
    /// make them return another byte: the engine refuses such output.
    fn output_format(&self) -> OutputFormat;

    /// Encrypt a value that is only read back. Equal inputs should give
    /// different outputs.
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>>;

    /// Reverse of `encrypt`.
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>>;

    /// Encrypt so that equal inputs always give equal outputs, for the life of
    /// the repository. The engine derives keys and references from the output,
    /// so its key can never change. Use a different key than `encrypt`.
    fn encrypt_deterministic(&self, plaintext: &[u8]) -> Result<Vec<u8>>;

    /// Reverse of `encrypt_deterministic`.
    fn decrypt_deterministic(&self, ciphertext: &[u8]) -> Result<Vec<u8>>;
}

/// The open sessions of one plugin.
///
/// The lock covers the lookup only: no encryption and no `open` runs under it.
/// A provider is dropped, and its keys cleared, when its last call ends.
pub struct SessionTable<P> {
    sessions: RwLock<Sessions<P>>,
}

struct Sessions<P> {
    open: HashMap<u64, Arc<P>>,
    last_handle: u64,
}

impl<P> Default for SessionTable<P> {
    fn default() -> Self {
        Self {
            sessions: RwLock::new(Sessions {
                open: HashMap::new(),
                last_handle: 0,
            }),
        }
    }
}

impl<P> SessionTable<P> {
    fn insert(&self, provider: P) -> u64 {
        // The map is valid after any panic: each change to it is one call.
        let mut sessions = self
            .sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        sessions.last_handle += 1;
        let handle = sessions.last_handle;
        sessions.open.insert(handle, Arc::new(provider));
        handle
    }

    fn get(&self, handle: u64) -> Result<Arc<P>> {
        self.sessions
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .open
            .get(&handle)
            .cloned()
            .ok_or(EncryptionError::NotInitialized)
    }

    fn remove(&self, handle: u64) -> Result<()> {
        let removed = self
            .sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .open
            .remove(&handle);
        // Dropped here, outside the lock.
        removed.map(drop).ok_or(EncryptionError::NotInitialized)
    }
}

/// Connects a provider to its table; implemented by `declare_session_interface!`.
pub trait SessionPlugin: SessionEncryption {
    fn sessions() -> &'static SessionTable<Self>;
}

/// The error code of the plugin interface for `error`.
fn error_code(error: &EncryptionError) -> i64 {
    match error {
        EncryptionError::BufferTooSmall { .. } => SZ_ENCRYPTION___OUTPUT_BUFFER_SIZE_ERROR,
        EncryptionError::InvalidSignature { .. } => SZ_ENCRYPTION___FAILED_SIGNATURE_VALIDATION,
        EncryptionError::NotInitialized | EncryptionError::Internal { .. } => {
            SZ_ENCRYPTION___CRITICAL_ERROR
        }
        EncryptionError::DecryptionFailed { .. } => SZ_ENCRYPTION___CANNOT_DECRYPT,
        EncryptionError::Unavailable { .. } => SZ_ENCRYPTION___UNAVAILABLE,
        EncryptionError::InvalidInput { .. }
        | EncryptionError::EncryptionFailed { .. }
        | EncryptionError::InitializationFailed { .. } => SZ_ENCRYPTION___ERROR,
    }
}

/// Runs `call`, reports its error, and keeps a panic from crossing into C.
///
/// # Safety
/// `error` must be null or hold `max_error_size` bytes; `error_size` must be
/// null or valid.
unsafe fn run(
    error: *mut libc::c_char,
    max_error_size: usize,
    error_size: *mut usize,
    call: impl FnOnce() -> Result<()>,
) -> i64 {
    let outcome = catch_unwind(AssertUnwindSafe(call)).unwrap_or_else(|_| {
        Err(EncryptionError::Internal {
            message: "the plugin panicked".to_string(),
        })
    });
    let (code, text) = match &outcome {
        Ok(()) => (SZ_ENCRYPTION___SUCCESS, String::new()),
        Err(e) => (error_code(e), e.to_string()),
    };
    let mut written = 0;
    if !error.is_null() && max_error_size > 0 {
        // Cut at a character boundary, so the text stays valid UTF-8.
        written = text.len().min(max_error_size - 1);
        while !text.is_char_boundary(written) {
            written -= 1;
        }
        // SAFETY: `written + 1 <= max_error_size`, which the caller guarantees.
        unsafe {
            std::ptr::copy_nonoverlapping(text.as_ptr(), error.cast::<u8>(), written);
            *error.add(written) = 0;
        }
    }
    if !error_size.is_null() {
        // SAFETY: non-null, and the caller guarantees it is valid.
        unsafe { *error_size = written };
    }
    code
}

/// # Safety
/// `data` must be null (only when `size` is 0) or hold `size` bytes.
unsafe fn input<'a>(data: *const u8, size: usize) -> Result<&'a [u8]> {
    if size == 0 {
        return Ok(&[]);
    }
    if data.is_null() {
        return Err(EncryptionError::InvalidInput {
            message: "the input is null".to_string(),
        });
    }
    // SAFETY: non-null, and the caller guarantees `size` bytes.
    Ok(unsafe { std::slice::from_raw_parts(data, size) })
}

/// # Safety
/// `result` must be null or hold `max_size` bytes; `result_size` must be null
/// or valid.
unsafe fn output(
    bytes: &[u8],
    result: *mut u8,
    max_size: usize,
    result_size: *mut usize,
) -> Result<()> {
    if result_size.is_null() {
        return Err(EncryptionError::InvalidInput {
            message: "the result size is null".to_string(),
        });
    }
    // SAFETY: non-null, and the caller guarantees it is valid.
    unsafe { *result_size = bytes.len() };
    if bytes.is_empty() {
        return Ok(());
    }
    if result.is_null() || bytes.len() > max_size {
        return Err(EncryptionError::BufferTooSmall {
            required: bytes.len(),
            available: if result.is_null() { 0 } else { max_size },
        });
    }
    // SAFETY: `result` holds `max_size` bytes and `bytes` fits.
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), result, bytes.len()) };
    Ok(())
}

unsafe extern "C" fn open<P: SessionPlugin>(
    settings: *const CParameterList,
    handle: *mut u64,
    error: *mut libc::c_char,
    max_error_size: libc::size_t,
    error_size: *mut libc::size_t,
) -> i64 {
    // SAFETY: the interface requires valid pointers; null ones are refused.
    unsafe {
        run(error, max_error_size, error_size, || {
            if handle.is_null() {
                return Err(EncryptionError::InvalidInput {
                    message: "the handle is null".to_string(),
                });
            }
            *handle = 0;
            let provider = P::open(&SessionSettings::from_c(settings)?)?;
            *handle = P::sessions().insert(provider);
            Ok(())
        })
    }
}

unsafe extern "C" fn close<P: SessionPlugin>(
    handle: u64,
    error: *mut libc::c_char,
    max_error_size: libc::size_t,
    error_size: *mut libc::size_t,
) -> i64 {
    // SAFETY: the interface requires valid pointers; null ones are ignored.
    unsafe {
        run(error, max_error_size, error_size, || {
            P::sessions().remove(handle)
        })
    }
}

unsafe extern "C" fn signature<P: SessionPlugin>(
    handle: u64,
    result: *mut u8,
    max_result_size: libc::size_t,
    result_size: *mut libc::size_t,
    error: *mut libc::c_char,
    max_error_size: libc::size_t,
    error_size: *mut libc::size_t,
) -> i64 {
    // SAFETY: the interface requires valid pointers; null ones are refused.
    unsafe {
        run(error, max_error_size, error_size, || {
            let provider = P::sessions().get(handle)?;
            output(
                provider.signature().as_bytes(),
                result,
                max_result_size,
                result_size,
            )
        })
    }
}

unsafe extern "C" fn validate_signature<P: SessionPlugin>(
    handle: u64,
    data: *const u8,
    data_size: libc::size_t,
    error: *mut libc::c_char,
    max_error_size: libc::size_t,
    error_size: *mut libc::size_t,
) -> i64 {
    // SAFETY: the interface requires valid pointers; null ones are refused.
    unsafe {
        run(error, max_error_size, error_size, || {
            let provider = P::sessions().get(handle)?;
            let signature = std::str::from_utf8(input(data, data_size)?).map_err(|_| {
                EncryptionError::InvalidInput {
                    message: "the signature is not UTF-8".to_string(),
                }
            })?;
            provider.validate_signature(signature)
        })
    }
}

unsafe extern "C" fn output_format<P: SessionPlugin>(
    handle: u64,
    format: *mut u32,
    error: *mut libc::c_char,
    max_error_size: libc::size_t,
    error_size: *mut libc::size_t,
) -> i64 {
    // SAFETY: the interface requires valid pointers; null ones are refused.
    unsafe {
        run(error, max_error_size, error_size, || {
            if format.is_null() {
                return Err(EncryptionError::InvalidInput {
                    message: "the format is null".to_string(),
                });
            }
            *format = P::sessions().get(handle)?.output_format() as u32;
            Ok(())
        })
    }
}

/// Which of the four transforms a table entry runs.
trait Transform<P> {
    fn apply(provider: &P, input: &[u8]) -> Result<Vec<u8>>;
}

macro_rules! transforms {
    ($($name:ident => $method:ident),+) => {$(
        struct $name;
        impl<P: SessionEncryption> Transform<P> for $name {
            fn apply(provider: &P, input: &[u8]) -> Result<Vec<u8>> {
                provider.$method(input)
            }
        }
    )+};
}

transforms!(
    Encrypt => encrypt,
    Decrypt => decrypt,
    EncryptDeterministic => encrypt_deterministic,
    DecryptDeterministic => decrypt_deterministic
);

#[allow(clippy::too_many_arguments)] // the C signature of SzEncryptionTransformFuncPtr
unsafe extern "C" fn transform<P: SessionPlugin, T: Transform<P>>(
    handle: u64,
    data: *const u8,
    data_size: libc::size_t,
    result: *mut u8,
    max_result_size: libc::size_t,
    result_size: *mut libc::size_t,
    error: *mut libc::c_char,
    max_error_size: libc::size_t,
    error_size: *mut libc::size_t,
) -> i64 {
    // SAFETY: the interface requires valid pointers; null ones are refused.
    unsafe {
        run(error, max_error_size, error_size, || {
            let provider = P::sessions().get(handle)?;
            // Cleared after the copy: for the decrypt calls it is plain text.
            let bytes = Zeroizing::new(T::apply(&provider, input(data, data_size)?)?);
            output(&bytes, result, max_result_size, result_size)
        })
    }
}

/// The function table of `P`; used by `declare_session_interface!`.
pub const fn session_api<P: SessionPlugin>() -> SzEncryptionPluginApi {
    SzEncryptionPluginApi {
        struct_size: size_of::<SzEncryptionPluginApi>(),
        abi_version: SZ_ENCRYPTION_ABI_VERSION,
        open: Some(open::<P>),
        close: Some(close::<P>),
        signature: Some(signature::<P>),
        validate_signature: Some(validate_signature::<P>),
        encrypt: Some(transform::<P, Encrypt>),
        decrypt: Some(transform::<P, Decrypt>),
        encrypt_deterministic: Some(transform::<P, EncryptDeterministic>),
        decrypt_deterministic: Some(transform::<P, DecryptDeterministic>),
        output_format: Some(output_format::<P>),
    }
}

/// Export the plugin interface for a `SessionEncryption` type.
///
/// ```rust,ignore
/// sz_common::declare_session_interface!(MySessionEncryption);
/// ```
#[macro_export]
macro_rules! declare_session_interface {
    ($provider:ty) => {
        impl $crate::session_interface::SessionPlugin for $provider {
            fn sessions() -> &'static $crate::session_interface::SessionTable<Self> {
                static SESSIONS: ::std::sync::LazyLock<
                    $crate::session_interface::SessionTable<$provider>,
                > = ::std::sync::LazyLock::new(Default::default);
                &SESSIONS
            }
        }

        static SESSION_API: $crate::session_interface::SzEncryptionPluginApi =
            $crate::session_interface::session_api::<$provider>();

        /// The plugin interface, or NULL for an engine older than it.
        #[unsafe(no_mangle)]
        pub extern "C" fn SzEncryption_GetApi(
            engine_version: u32,
        ) -> *const $crate::session_interface::SzEncryptionPluginApi {
            if engine_version < $crate::session_interface::SZ_ENCRYPTION_ABI_VERSION {
                ::std::ptr::null()
            } else {
                &SESSION_API
            }
        }

        // Compile-time check: the export matches its typedef.
        const _: $crate::session_interface::SzEncryptionGetApiFuncPtr = Some(SzEncryption_GetApi);
    };
}
