# Senzing Rust Encryption Plugins

Rust implementations of the Senzing encryption plugin interface. Each plugin compiles to a C-compatible shared library (`.so`) that Senzing loads at runtime via `dlopen`. Three plugins are included: a post-quantum plugin (AES-256-GCM-SIV data encryption with an ML-KEM-1024 wrapped key), an AES-256-CBC reference plugin (deterministic — fixed IV in both modes) and a dummy XOR plugin for development. All serve as reference implementations for writing your own — see [Security caveats](#security-caveats) before deploying any of them to production.

## Quick Start

### Build

```bash
cargo build --release --workspace
```

Output: `libsz_pq_encrypt_plugin`, `libsz_aes_encrypt_plugin` and `libsz_dummy_encrypt_plugin` (`.so` on Linux, `.dylib` on macOS) plus the `sz_pq_keytool` key tool, all in `target/release/`

### Configure Environment

Post-quantum plugin: for a local trial, run these from the workspace root. `keygen` prints `SZ_PQ_DECAP_KEY` (private) and `SZ_PQ_ENCAP_KEY` (public); `wrap` prints `SZ_PQ_WRAPPED_KEY` for a new data key. Run `wrap` once and give every Senzing process the same values. For real deployments and key rotation, see [sz_pq_plugin/README.md](sz_pq_plugin/README.md).

```bash
eval "$(target/release/sz_pq_keytool keygen | sed 's/^/export /')"
export "$(target/release/sz_pq_keytool wrap "$SZ_PQ_ENCAP_KEY")"
```

AES plugin:

```bash
export SZ_AES_KEY="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"  # 64 hex chars (32 bytes)
export SZ_AES_IV="0123456789abcdef0123456789abcdef"                                    # 32 hex chars (16 bytes)
```

Dummy plugin:

```bash
export SZ_DUMMY_KEY="44554d4d595f584f525f763130"  # any even number of hex chars
```

The dummy plugin also accepts an empty key for **passthrough mode** — XOR and
base64 are skipped, output is `"ENC:" + plaintext` verbatim:

```bash
export SZ_DUMMY_KEY=""
```

This is intended for test fixtures where you want the encryption pipeline
exercised end-to-end without transforming on-disk bytes — e.g. mirroring a
cleartext-style reference plugin where corpus expected values are plaintext.
The env var must be _set but empty_; unset still errors out so the operator
can't accidentally no-op the plugin by forgetting to configure it.

### Configure Senzing

Point Senzing at the plugin library and ensure it can find it:

```bash
export LD_LIBRARY_PATH=/path/to/target/release:$LD_LIBRARY_PATH
```

### Test

```bash
cargo test --workspace
```

No environment variables needed — tests use direct initialization to avoid `env::set_var` race conditions.

## Implementing Your Own Plugin

The dummy plugin (`sz_dummy_plugin`) is the simplest reference. Use it as your starting point. A plugin consists of three things:

1. A struct that implements `EncryptionProvider`
2. A one-line macro invocation that generates the C FFI
3. A `Cargo.toml` that builds a `cdylib`

### Step 1: Create the Crate

```
sz_my_plugin/
├── Cargo.toml
└── src/
    ├── lib.rs
    ├── my_encryption.rs
    └── c_interface.rs
```

Add to root `Cargo.toml`:

```toml
[workspace]
members = [
    "sz_common",
    "sz_my_plugin",
]
```

Your `Cargo.toml`:

```toml
[package]
name = "sz_my_plugin"
version = "0.1.0"
edition = "2024"

[lib]
name = "sz_my_encrypt_plugin"
crate-type = ["cdylib", "rlib"]  # cdylib = shared library for C, rlib = for Rust tests

[dependencies]
sz_common = { workspace = true }
libc = { workspace = true }
zeroize = { workspace = true }
# ... your crypto dependencies
```

### Step 2: Implement `EncryptionProvider`

The trait (`sz_common::traits`) defines the contract Senzing expects:

| Method                                     | Purpose                                                                 |
| ------------------------------------------ | ----------------------------------------------------------------------- |
| `init(&mut self)`                          | Read configuration (typically env vars), set up keys. Called once.      |
| `close(&mut self)`                         | Zeroize keys and release resources. Called once.                        |
| `signature(&self)`                         | Return a static string identifying your algorithm (e.g. `"MY_ALG_v1"`). |
| `validate_signature(&self, sig)`           | Return `Ok(())` if `sig` matches your signature, else error.            |
| `encrypt(&self, plaintext)`                | Non-deterministic encryption (random IV each call).                     |
| `encrypt_deterministic(&self, plaintext)`  | Same plaintext always produces same ciphertext.                         |
| `decrypt(&self, ciphertext)`               | Reverse of `encrypt`.                                                   |
| `decrypt_deterministic(&self, ciphertext)` | Reverse of `encrypt_deterministic`.                                     |

Your struct must also implement `Default` (the macro uses it to construct instances).

Minimal example (see `sz_dummy_plugin/src/dummy_encryption.rs` for the full version):

```rust
use sz_common::{EncryptionProvider, EncryptionError, Result, parse_hex_string};
use zeroize::Zeroize;

pub struct MyEncryption {
    key: Vec<u8>,
}

impl Default for MyEncryption {
    fn default() -> Self { Self { key: Vec::new() } }
}

impl EncryptionProvider for MyEncryption {
    fn init(&mut self) -> Result<()> {
        let key_hex = std::env::var("MY_KEY")
            .map_err(|_| EncryptionError::InitializationFailed {
                message: "MY_KEY environment variable not set".to_string(),
            })?;
        self.key = parse_hex_string(&key_hex, "MY_KEY")?;
        Ok(())
    }

    fn close(&mut self) -> Result<()> {
        self.key.zeroize();
        Ok(())
    }

    fn signature(&self) -> &'static str { "MY_ALG_v1" }

    fn validate_signature(&self, sig: &str) -> Result<()> {
        if sig == self.signature() { Ok(()) }
        else { Err(EncryptionError::InvalidSignature { signature: sig.to_string() }) }
    }

    fn encrypt(&self, plaintext: &str) -> Result<String> { todo!() }
    fn encrypt_deterministic(&self, plaintext: &str) -> Result<String> { todo!() }
    fn decrypt(&self, ciphertext: &str) -> Result<String> { todo!() }
    fn decrypt_deterministic(&self, ciphertext: &str) -> Result<String> { todo!() }
}

impl Drop for MyEncryption {
    fn drop(&mut self) { self.key.zeroize(); }
}
```

Key rules:

- All encrypted output should be prefixed with `ENC:` (use `sz_common::add_encryption_prefix`)
- Decrypt must handle the `ENC:` prefix (use `sz_common::remove_encryption_prefix`)
- Use `sz_common::parse_hex_string` for hex key parsing instead of rolling your own
- Implement `Drop` to zeroize key material

### Step 3: Generate the C Interface

`c_interface.rs` — this is the entire file:

```rust
use crate::my_encryption::MyEncryption;

sz_common::declare_c_interface!(MyEncryption);
```

The macro generates all 8 `extern "C"` functions that Senzing expects (`G2Encryption_InitPlugin`, `G2Encryption_ClosePlugin`, etc.). It handles:

- Global singleton state via `OnceLock<Mutex<Option<T>>>`
- Thread-safe access via `Mutex`
- C string conversion and error buffer population
- Mapping `EncryptionError` variants to C error codes

### Step 4: Wire Up `lib.rs`

```rust
mod c_interface;
mod my_encryption;

pub use c_interface::*;
pub use my_encryption::MyEncryption;
pub use sz_common::{EncryptionError, EncryptionProvider, Result};

pub const MY_SIGNATURE: &str = "MY_ALG_v1";
```

### Step 5: Test Without Environment Variables

Add an `init_with_key` method gated behind `#[cfg(test)]` so tests don't need `env::set_var`:

```rust
#[cfg(test)]
pub fn init_with_key(&mut self, key_hex: &str) -> Result<()> {
    self.key = parse_hex_string(key_hex, "key")?;
    Ok(())
}
```

Build and verify:

```bash
cargo build --release -p sz_my_plugin
cargo test -p sz_my_plugin
```

## Per-Session Interface

The original interface keeps one key per process. A plugin that also exports
`SzEncryption_GetApi` can serve many sessions, each with its own key. Implement
`SessionEncryption` and add one line to `c_interface.rs`:

```rust
sz_common::declare_session_interface!(MySession);
```

`SzEncryption_GetApi` returns a table of functions (`SzEncryptionPluginApi` in
the header). `open` gets the session's `DATA_ENCRYPTION` settings and returns a
handle; every other call names the handle.

| Rule | |
| --- | --- |
| Keys | From the settings, never the environment, which all sessions share |
| Data | Bytes. No prefix, base64 or terminator. NUL is allowed |
| Small buffer | `-5`, the size needed in `*result_size`, nothing written |
| Threads | Any call, on any handle, at any time |
| Handles | Never reused. A closed handle is refused |
| Errors | `-40` the data does not decrypt, `-50` unavailable (retry may work), `-20` the plugin cannot go on or the handle is not open, `-30` wrong signature, `-1` anything else |
| Error text | Never contains the data or a key |

**The deterministic output can never change** while a repository exists. The
engine derives its keys and references from it, so a new hash key means loading
the data again. Use a random hash key, keep it wrapped by a KMS key, and rotate
the KMS key. Never use a passphrase.

**The value key can change** while the repository is in use. The AES and
post-quantum plugins use AES-256-GCM-SIV with separate keys, and these settings
(keys in hex):

| Setting | AES | Post-quantum |
| --- | --- | --- |
| `ENCRYPTION_KEY` | Value key | ML-KEM-1024 seed that unwraps the other keys |
| `ENCRYPTION_WRAPPED_KEY` | | Value key, wrapped |
| `ENCRYPTION_HASH_KEY` | Hash key | Hash key, wrapped |
| `ENCRYPTION_KEY_ID` | ID of the value key, 0-255, default 0 | Same |
| `ENCRYPTION_PREVIOUS_KEYS` | Earlier value keys, for reading: `id:key,id:key` | Same, wrapped |

To replace the value key, give the new key a new ID and move the old one to
`ENCRYPTION_PREVIOUS_KEYS`. Remove the old one only when no stored value uses
it.

## Architecture

Three layers, each with a single responsibility:

```
┌─────────────────────────────────────────────────┐
│  sz_common                                      │
│  ├── EncryptionProvider trait (the contract)     │
│  ├── declare_c_interface! macro (C FFI glue)    │
│  ├── EncryptionError (error types + C codes)    │
│  └── utils (hex parsing, string conversion)     │
└─────────────────────────────────────────────────┘
          ▲                        ▲
          │ implements trait        │ invokes macro
┌─────────┴──────────┐  ┌─────────┴──────────┐  ┌────────────────────┐
│  sz_pq_plugin      │  │  sz_aes_plugin     │  │  sz_dummy_plugin   │
│  PqEncryption      │  │  AesEncryption     │  │  DummyEncryption   │
│  (AES-256-GCM-SIV, │  │  (AES-256-CBC)     │  │  (XOR cipher)      │
│   ML-KEM-1024 key) │  │                    │  │                    │
└────────────────────┘  └────────────────────┘  └────────────────────┘
```

Each plugin compiles to an independent `.so` with no runtime dependency on the others.

### Project Structure

```
sz_rust_encrypt_plugin/
├── Cargo.toml                    # Workspace root
├── deny.toml                     # License policy
├── include/
│   └── sz_encrypt_plugin.h       # Shared C header (all plugins export the same interface)
├── sz_common/src/
│   ├── traits.rs                 # EncryptionProvider trait
│   ├── c_interface_macro.rs      # declare_c_interface! macro
│   ├── errors.rs                 # EncryptionError + C error codes
│   └── utils.rs                  # parse_hex_string, C string helpers
├── sz_aes_plugin/src/
│   ├── aes_encryption.rs         # AES-256-CBC implementation
│   └── c_interface.rs            # One-line macro invocation
├── sz_pq_plugin/src/
│   ├── pq_encryption.rs          # AES-256-GCM-SIV field encryption
│   ├── key_wrap.rs               # ML-KEM-1024 data-key wrap/unwrap
│   ├── bin/sz_pq_keytool.rs      # keygen / wrap / rewrap tool
│   └── c_interface.rs            # One-line macro invocation
├── sz_dummy_plugin/src/
│   ├── dummy_encryption.rs       # XOR implementation
│   └── c_interface.rs            # One-line macro invocation
├── examples/
│   ├── test_pq_plugin.c          # C integration test
│   ├── run_test_pq.sh            # Runs test_pq with throwaway keytool keys
│   ├── test_aes_plugin.c         # C integration test
│   └── test_dummy_plugin.c       # C integration test
└── CMakeLists.txt                # Builds C examples against the .so files
```

## Reference

### C Interface

All plugins export the same 8 functions. See `include/sz_encrypt_plugin.h` for the full declarations.

| Function                                      | Purpose                        |
| --------------------------------------------- | ------------------------------ |
| `G2Encryption_InitPlugin`                     | Initialize plugin, read config |
| `G2Encryption_ClosePlugin`                    | Clean up and release resources |
| `G2Encryption_GetSignature`                   | Return algorithm identifier    |
| `G2Encryption_ValidateSignatureCompatibility` | Check if a signature is ours   |
| `G2Encryption_EncryptDataField`               | Non-deterministic encrypt      |
| `G2Encryption_DecryptDataField`               | Decrypt                        |
| `G2Encryption_EncryptDataFieldDeterministic`  | Deterministic encrypt          |
| `G2Encryption_DecryptDataFieldDeterministic`  | Deterministic decrypt          |

All functions return `int64_t`: `0` on success, negative error code on failure.

### Error Codes

Per the [Senzing encryption plugin spec](https://github.com/Senzing/senzing-data-encryption-specification/blob/main/src/interface/g2EncryptionPluginInterface_defs.h):

| Code | Constant                                             | Meaning                               |
| ---- | ---------------------------------------------------- | ------------------------------------- |
| 0    | `G2_ENCRYPTION_PLUGIN___SUCCESS`                     | Success                               |
| -1   | `G2_ENCRYPTION_PLUGIN___SIMPLE_ERROR`                | Recoverable error                     |
| -5   | `G2_ENCRYPTION_PLUGIN___OUTPUT_BUFFER_SIZE_ERROR`    | Output buffer too small               |
| -20  | `G2_ENCRYPTION_PLUGIN___CRITICAL_ERROR`              | Critical error (e.g. not initialized) |
| -30  | `G2_ENCRYPTION_PLUGIN___FAILED_SIGNATURE_VALIDATION` | Signature mismatch                    |

### Plugin Signatures

| Plugin       | Signature                      | Environment Variables                    |
| ------------ | ------------------------------ | ---------------------------------------- |
| Post-quantum | `GCMSIV_MLKEM1024_<key check>` | `SZ_PQ_DECAP_KEY`, `SZ_PQ_WRAPPED_KEY`   |
| AES          | `AES256_CBC_v1.0`              | `SZ_AES_KEY`, `SZ_AES_IV`                |
| Dummy        | `DUMMY_XOR_v1.0`               | `SZ_DUMMY_KEY`                           |

The per-session interface stores other formats, so its signatures differ: `GCMSIV_MLKEM_v2_<key check>`,
`AES256GCMSIV_v2_<key check>` (the check value names the hash key) and `DUMMY_XOR_v2.0`.

### Security caveats

- **Post-quantum plugin**: AES-256-GCM-SIV over values padded to 16-byte blocks, so stored sizes reveal only the length rounded up to 16 bytes. Deterministic fields use a fixed nonce, which also reveals when two values are equal — across all deterministic fields, since the plugin API does not say which field a value belongs to. Edited bytes are detected, but a valid value copied to another row or field of the same mode is not. The signature ends in a key check value, so the engine refuses a process whose data key differs from the repository's. The data key arrives wrapped with ML-KEM-1024; the wrapped key is confidential but not authenticated, so protect it from tampering. Keys come only from the environment (the engine's `DATA_ENCRYPTION` key/IV settings are ignored) — production deployments should source them from an HSM or secrets manager.
- **AES plugin**: AES-256-CBC with PKCS#7 padding. Key material is zeroized on close and drop. The included implementation uses a fixed IV for both deterministic and non-deterministic modes (delegates `encrypt` to `encrypt_deterministic`) — a real deployment should use random IVs for non-deterministic mode. The ciphertext is not authenticated: an edited value is not reliably detected. Use the post-quantum plugin where that matters. The per-session interface is not affected: it uses AES-256-GCM-SIV, which detects edited values.
- **Dummy plugin**: XOR cipher. Not cryptographically secure. Use only for development and testing.

## License

Apache-2.0. See [LICENSE](LICENSE).
