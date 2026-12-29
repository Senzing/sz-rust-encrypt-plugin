//! The C interface, called the way the engine calls it: only
//! through the table `SzEncryption_GetApi` returns.

use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, mpsc};
use std::time::Duration;
use sz_common::session_interface::*;
use sz_common::{EncryptionError, Result};

/// Prefixes the data with the session's `KEY`. Some inputs ask for a failure.
struct Echo {
    key: String,
}

static LIVE: AtomicUsize = AtomicUsize::new(0);
static BLOCKED: std::sync::Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> =
    std::sync::Mutex::new(None);

impl Drop for Echo {
    fn drop(&mut self) {
        if self.key == "counted" {
            LIVE.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl SessionEncryption for Echo {
    fn open(settings: &SessionSettings) -> Result<Self> {
        let key = settings.require("KEY")?.to_string();
        if key == "counted" {
            LIVE.fetch_add(1, Ordering::SeqCst);
        }
        Ok(Self { key })
    }
    fn signature(&self) -> &str {
        &self.key
    }
    fn output_format(&self) -> OutputFormat {
        match self.key.as_str() {
            "ascii" => OutputFormat::Ascii,
            _ => OutputFormat::Binary,
        }
    }
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        match plaintext {
            b"panic" => panic!("on purpose"),
            b"kms" => Err(EncryptionError::Unavailable {
                message: "é".repeat(500),
            }),
            b"block" => {
                let (started, release) = BLOCKED.lock().unwrap().take().unwrap();
                started.send(()).unwrap();
                release.recv().unwrap();
                Ok(self.key.clone().into_bytes())
            }
            _ => Ok([self.key.as_bytes(), plaintext].concat()),
        }
    }
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        ciphertext
            .strip_prefix(self.key.as_bytes())
            .map(<[u8]>::to_vec)
            .ok_or_else(|| EncryptionError::DecryptionFailed {
                message: "wrong key".to_string(),
            })
    }
    fn encrypt_deterministic(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt(plaintext)
    }
    fn decrypt_deterministic(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt(ciphertext)
    }
}

sz_common::declare_session_interface!(Echo);

fn api() -> &'static SzEncryptionPluginApi {
    // SAFETY: the table is static.
    unsafe { SzEncryption_GetApi(SZ_ENCRYPTION_ABI_VERSION).as_ref() }.unwrap()
}

fn open(pairs: &[(&str, &str)]) -> std::result::Result<u64, (i64, String)> {
    let strings: Vec<_> = pairs
        .iter()
        .map(|(n, v)| (CString::new(*n).unwrap(), CString::new(*v).unwrap()))
        .collect();
    let mut tuples: Vec<_> = strings
        .iter()
        .map(|(n, v)| CParameterTuple {
            param_name: n.as_ptr(),
            param_value: v.as_ptr(),
        })
        .collect();
    let list = CParameterList {
        param_tuples: tuples.as_mut_ptr(),
        num_parameters: tuples.len(),
    };
    let (mut handle, mut error, mut size) = (99, [1; 200], 0);
    // SAFETY: every pointer is valid for the call.
    let code = unsafe {
        api().open.unwrap()(
            &list,
            &mut handle,
            error.as_mut_ptr(),
            error.len(),
            &mut size,
        )
    };
    if code == SZ_ENCRYPTION___SUCCESS {
        Ok(handle)
    } else {
        assert_eq!(handle, 0, "a failed open gives no handle");
        // SAFETY: the plugin terminates the text.
        let text = unsafe { CStr::from_ptr(error.as_ptr()) }.to_str().unwrap();
        assert_eq!(text.len(), size);
        Err((code, text.to_string()))
    }
}

fn close(handle: u64) -> i64 {
    // SAFETY: null error pointers are allowed.
    unsafe { api().close.unwrap()(handle, std::ptr::null_mut(), 0, std::ptr::null_mut()) }
}

fn call(
    function: SzEncryptionTransformFuncPtr,
    handle: u64,
    input: &[u8],
    capacity: usize,
) -> (i64, Vec<u8>, usize, String) {
    let mut result = vec![0xAA; capacity];
    let (mut size, mut error, mut error_size) = (0, [1; 101], 0);
    // SAFETY: every pointer is valid for the call.
    let code = unsafe {
        function.unwrap()(
            handle,
            input.as_ptr(),
            input.len(),
            result.as_mut_ptr(),
            capacity,
            &mut size,
            error.as_mut_ptr(),
            error.len(),
            &mut error_size,
        )
    };
    // SAFETY: the plugin terminates the text; `to_str` also proves it is UTF-8.
    let text = unsafe { CStr::from_ptr(error.as_ptr()) }.to_str().unwrap();
    assert_eq!(text.len(), error_size);
    (code, result, size, text.to_string())
}

fn encrypt(handle: u64, input: &[u8]) -> (i64, Vec<u8>) {
    let (code, mut result, size, _) = call(api().encrypt, handle, input, 4096);
    result.truncate(if code == 0 { size } else { 0 });
    (code, result)
}

#[test]
fn the_table_states_its_version_and_size() {
    assert_eq!(api().abi_version, 3);
    assert_eq!(api().struct_size, size_of::<SzEncryptionPluginApi>());
    assert!(
        SzEncryption_GetApi(1).is_null(),
        "an engine that is too old"
    );
    assert!(
        !SzEncryption_GetApi(9).is_null(),
        "a newer engine gets the version there is"
    );
}

#[test]
fn sessions_keep_their_own_key_and_close_alone() {
    let (a, b) = (
        open(&[("KEY", "a")]).unwrap(),
        open(&[("KEY", "b")]).unwrap(),
    );
    assert_eq!(encrypt(a, b"x"), (0, b"ax".to_vec()));
    assert_eq!(encrypt(b, b"x"), (0, b"bx".to_vec()));
    assert_eq!(close(a), 0);
    assert_eq!(encrypt(b, b"x"), (0, b"bx".to_vec()), "b outlives a");
    assert_eq!(encrypt(a, b"x").0, SZ_ENCRYPTION___CRITICAL_ERROR);
    assert_eq!(close(a), SZ_ENCRYPTION___CRITICAL_ERROR, "closed twice");
    let c = open(&[("KEY", "c")]).unwrap();
    assert_ne!(a, c, "a handle is never reused");
    assert_eq!((close(b), close(c)), (0, 0));
}

#[test]
fn data_is_bytes_and_a_small_buffer_reports_the_size_needed() {
    let handle = open(&[("KEY", "k")]).unwrap();
    let data = [0, 0xFF, b'\n', 0];
    let (code, result, size, _) = call(api().encrypt, handle, &data, 4);
    assert_eq!((code, size), (SZ_ENCRYPTION___OUTPUT_BUFFER_SIZE_ERROR, 5));
    assert_eq!(result, [0xAA; 4], "nothing is written");
    let (code, result, size, error) = call(api().encrypt, handle, &data, 5);
    assert_eq!((code, size, error.as_str()), (0, 5, ""));
    assert_eq!(
        result,
        [b'k', 0, 0xFF, b'\n', 0],
        "no terminator, no prefix"
    );
    let (code, result, size, _) = call(api().decrypt, handle, &result, 8);
    assert_eq!((code, &result[..size]), (0, &data[..]));
    let (code, _, size, _) = call(api().decrypt, handle, b"k", 0);
    assert_eq!((code, size), (0, 0), "an empty value needs no buffer");
    assert_eq!(close(handle), 0);
}

#[test]
fn errors_have_their_own_codes_and_fit_the_buffer() {
    let handle = open(&[("KEY", "k")]).unwrap();
    let (code, _, _, error) = call(api().decrypt, handle, b"secret", 100);
    assert_eq!(code, SZ_ENCRYPTION___CANNOT_DECRYPT);
    assert!(!error.contains("secret"));
    let (code, _, _, error) = call(api().encrypt, handle, b"kms", 100);
    assert_eq!(code, SZ_ENCRYPTION___UNAVAILABLE);
    assert!(
        (99..=100).contains(&error.len()),
        "cut to the buffer at a character: {}",
        error.len()
    );
    assert_eq!(
        call(api().encrypt, handle, b"panic", 100).0,
        SZ_ENCRYPTION___CRITICAL_ERROR
    );
    assert_eq!(encrypt(handle, b"x").0, 0, "usable after a panic");
    assert_eq!(close(handle), 0);

    let (code, error) = open(&[("OTHER", "secret")]).unwrap_err();
    assert_eq!(code, SZ_ENCRYPTION___ERROR);
    assert!(error.contains("KEY") && !error.contains("secret"));
}

#[test]
fn a_signature_is_checked_per_session() {
    let handle = open(&[("KEY", "sig")]).unwrap();
    let validate = |text: &[u8]| {
        // SAFETY: valid input, null error pointers are allowed.
        unsafe {
            api().validate_signature.unwrap()(
                handle,
                text.as_ptr(),
                text.len(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
            )
        }
    };
    assert_eq!(validate(b"sig"), 0);
    assert_eq!(
        validate(b"other"),
        SZ_ENCRYPTION___FAILED_SIGNATURE_VALIDATION
    );
    assert_eq!(close(handle), 0);
}

#[test]
fn a_refused_signature_is_not_quoted() {
    let handle = open(&[("KEY", "sig")]).unwrap();
    let (mut error, mut size) = ([1; 200], 0);
    let stored = b"from the repository";
    // SAFETY: every pointer is valid for the call.
    let code = unsafe {
        api().validate_signature.unwrap()(
            handle,
            stored.as_ptr(),
            stored.len(),
            error.as_mut_ptr(),
            error.len(),
            &mut size,
        )
    };
    assert_eq!(code, SZ_ENCRYPTION___FAILED_SIGNATURE_VALIDATION);
    // SAFETY: the plugin terminates the text.
    let text = unsafe { CStr::from_ptr(error.as_ptr()) }.to_str().unwrap();
    assert!(
        text.contains("19 bytes") && !text.contains("repository"),
        "{text}"
    );
    assert_eq!(close(handle), 0);
}

#[test]
fn each_session_states_its_output_format() {
    let format_of = |handle| {
        let mut format = 99;
        // SAFETY: the format is valid; null error pointers are allowed.
        let code = unsafe {
            api().output_format.unwrap()(
                handle,
                &mut format,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
            )
        };
        (code, format)
    };
    let ascii = open(&[("KEY", "ascii")]).unwrap();
    let binary = open(&[("KEY", "b")]).unwrap();
    assert_eq!(format_of(ascii), (0, SZ_ENCRYPTION_OUTPUT___ASCII));
    assert_eq!(format_of(binary), (0, SZ_ENCRYPTION_OUTPUT___BINARY));
    assert_eq!((close(ascii), close(binary)), (0, 0));
    assert_eq!(format_of(ascii).0, SZ_ENCRYPTION___CRITICAL_ERROR);
    // SAFETY: a null format is refused.
    let code = unsafe {
        api().output_format.unwrap()(
            binary,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(code, SZ_ENCRYPTION___ERROR);
}

#[test]
fn closing_during_a_call_neither_waits_nor_breaks_the_call() {
    let handle = open(&[("KEY", "counted")]).unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *BLOCKED.lock().unwrap() = Some((started_tx, release_rx));
    std::thread::scope(|scope| {
        let running = scope.spawn(|| encrypt(handle, b"block"));
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        // Other sessions open, run and close while the call is blocked.
        let other = open(&[("KEY", "o")]).unwrap();
        assert_eq!(encrypt(other, b"x"), (0, b"ox".to_vec()));
        assert_eq!(close(other), 0);
        assert_eq!(close(handle), 0);
        assert_eq!(
            LIVE.load(Ordering::SeqCst),
            1,
            "the call still holds the key"
        );
        release_tx.send(()).unwrap();
        assert_eq!(running.join().unwrap(), (0, b"counted".to_vec()));
    });
    assert_eq!(
        LIVE.load(Ordering::SeqCst),
        0,
        "dropped when the call ended"
    );
}

#[test]
fn many_threads_open_use_and_close() {
    const THREADS: usize = 16;
    let start = Barrier::new(THREADS);
    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                for round in 0..200 {
                    let key = format!("{thread}-{round}-");
                    let handle = open(&[("KEY", &key)]).unwrap();
                    let (code, sealed) = encrypt(handle, b"data");
                    assert_eq!((code, sealed), (0, format!("{key}data").into_bytes()));
                    assert_eq!(close(handle), 0);
                }
            });
        }
    });
}
