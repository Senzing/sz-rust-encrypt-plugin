# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Breaking (for Senzing V5)

- The plugins have only the interface of Senzing V5, `SzEncryption_GetApi`. The eight `G2Encryption_*` functions,
  `EncryptionProvider`, `declare_c_interface!`, their types and constants in the header, and the environment variables
  `SZ_AES_KEY`, `SZ_AES_IV`, `SZ_DUMMY_KEY`, `SZ_PQ_DECAP_KEY` and `SZ_PQ_WRAPPED_KEY` (except in `sz_pq_keytool`) are
  gone. Plugins for V4 are on `main`.
- The dummy plugin without a key returns printable ASCII: `%` and bytes outside 0x20 to 0x7E are escaped.

### Added

- `sz_aes_v4_plugin`: the V4 AES example plugin's format (key, output and signature unchanged) through the interface of
  V5. Its tests hold values that the released v0.6.1 plugin wrote.
- README: how to move a V4 plugin to V5, and what the stored values disclose.
- Room for 1,024 open sessions from the start, so that opening one does not move the table of sessions. ThreadSanitizer
  took the move for a data race of the engine that loads the plugin. More sessions still work.
- `examples/test_plugin.c` replaces the three C examples: it loads any plugin with `dlopen`, as Senzing does.

### Security

- Keys in hex are decoded without leaving fragments in freed memory (`sz_common::decode_hex_secret`, before only in the
  post-quantum plugin). `parse_hex_string` is gone.
- The error for a wrong signature gives its length and no longer quotes it.

## Before the V5 branch dropped the V4 interface

### Added

- Per-session C interface, beside the original one: `SzEncryption_GetApi`
  returns a versioned table of functions. `open` takes a session's own settings
  and returns a handle, so one process can use many keys. Data is raw bytes (no
  prefix, base64 or terminator), a small buffer reports the size needed, and
  "does not decrypt" and "unavailable" have their own error codes. The original
  eight functions and their formats are unchanged.
- The per-session AES and post-quantum plugins store the same format,
  AES-256-GCM-SIV (`sz_common::session_cipher`), which always reports a wrong
  key. Their signatures name the hash key.
- `SessionEncryption` and `declare_session_interface!` in `sz_common`, and a
  per-session form of the AES, post-quantum and dummy plugins. They read their
  keys from the settings, never from the environment.
- Separate hash and value keys in the per-session AES and post-quantum
  plugins. The value key can be replaced while a repository is in use
  (`ENCRYPTION_KEY_ID`, `ENCRYPTION_PREVIOUS_KEYS`); the hash key never can.
- `sz_pq_plugin` (`libsz_pq_encrypt_plugin`): post-quantum encryption plugin.
  Every value (including empty) is PKCS#7-padded to 16-byte blocks and
  encrypted with AES-256-GCM-SIV (RFC 8452): random nonce for `encrypt`, fixed
  nonce for `encrypt_deterministic`. The 256-bit data key is delivered wrapped
  with ML-KEM-1024 (FIPS 203) via `SZ_PQ_DECAP_KEY` / `SZ_PQ_WRAPPED_KEY`.
  Signature `GCMSIV_MLKEM1024_` + an 8-hex key check value (25 characters,
  the engine's `SYS_VARS.VAR_VALUE VARCHAR(25)` limit), so the engine refuses a
  process whose data key differs from the repository's. Key material is wiped
  on drop where the code controls it (`zeroize` features of `ml-kem`, `aes`,
  `aes-gcm-siv` and `polyval`).
- `sz_pq_keytool`: `keygen` (ML-KEM-1024 key pair), `wrap` (wrap a new random
  data key) and `rewrap` (re-wrap the current data key to a new key pair);
  prints the plugin signature for the data key. Errors never echo key values.
- `examples/test_pq_plugin.c` and `examples/run_test_pq.sh`: end-to-end C test
  with throwaway keys, part of `run_all_tests` / `run_tests` in both CMake
  projects.
- Known-answer tests: the IETF LAMPS ML-KEM-1024 example key, and pinned
  field and wrapped-key formats.

### Changed

- `EncryptionProvider::signature` returns `&str` instead of `&'static str`, so
  a signature can depend on the key. Existing implementations compile as is.
- CMake: library paths use `CMAKE_SHARED_LIBRARY_SUFFIX` (`.dylib` on macOS);
  `sz_pq_keytool` and the runner script are installed.
- Workspace `rust-version` 1.85 → 1.89 (required by `aes` 0.9.4);
  dependencies updated, `ctutils` 0.4.8 for RUSTSEC-2026-0385.
- `aes` 0.9.4 adds a VAES-512 (AVX-512) backend that is used only when the CPU
  supports it (runtime-dispatched). G2's ISA-baseline gate allow-lists
  dispatched code by symbol name and needs `vaes` added when it picks up this
  version.

### Fixed

- C examples `test_aes` and `test_dummy` passed the signature length minus 1
  (a leftover from when the reported size included the NUL), so signature
  validation failed.

## [0.6.0] - 2026-05-02

### Added

- `sz_dummy_plugin` passthrough mode — `SZ_DUMMY_KEY=""` (set but empty)
  selects no-XOR / no-base64 output: `"ENC:" + plaintext` verbatim. Lets test
  fixtures whose corpus expected values are plaintext (e.g. a cleartext-style
  reference) exercise the plugin end-to-end without transforming on-disk
  bytes. Unset `SZ_DUMMY_KEY` still errors so the plugin can't be silently
  no-op'd.
- `declare_c_interface!` macro in `sz_common` — eliminates ~600 lines of duplicated C FFI boilerplate
- `parse_hex_string()` utility in `sz_common` — shared hex parsing for all plugins
- `init_with_key()`/`init_with_key_iv()` test helpers — avoids `unsafe { env::set_var() }` race conditions
- Single shared C header `include/sz_encrypt_plugin.h` for all plugins
- `deny.toml` for license policy enforcement
- GitHub Actions CI workflow (fmt, clippy, test, build, doc)
- GitHub Actions security workflow (cargo-audit, cargo-deny license check, weekly schedule)
- `CHANGELOG.md`

### Fixed

- `string_to_c_buffer` reported `actual_size = bytes.len() + 1`, including
  the trailing null terminator in the byte count returned to the engine.
  C++ reference plugins follow the spec and report `bytes.len()` (payload
  only). Engine consumers reading `actual_size` bytes therefore stored
  `<value>\0` rows on disk, mismatching SQL_TABLE comparisons against
  C++ baselines and breaking any consumer that derived a string length
  from this field. Affects every Rust plugin built on `sz_common`.
- Error codes now match the Senzing encryption plugin spec (0, -1, -5, -20, -30)
- Return type changed from `int`/`i32` to `int64_t`/`i64` per spec
- `InitPlugin` first parameter changed from `void*` to `const struct CParameterList*` per spec

### Changed

- Updated `thiserror` from 1.x to 2.x
- Updated `zeroize` minimum from 1.7 to 1.8
- Updated `proptest` minimum from 1.4 to 1.10
- Added `license = "Apache-2.0"` and `rust-version = "1.85"` workspace metadata
- Committed `Cargo.lock` (removed from `.gitignore`)
- Added `build/` and `COMMIT_MESSAGE.txt` to `.gitignore`
- Updated `CMakeLists.txt` to reference shared header location
- Rewrote README for two audiences: plugin users and plugin implementors
- AES plugin docs now honestly describe the reference implementation:
  both `encrypt()` and `encrypt_deterministic()` use the same fixed IV
  configured at init time (the spec's non-deterministic / deterministic
  split is collapsed). Updated top-level `README.md`, `sz_aes_plugin/README.md`,
  module/struct doc in `sz_aes_plugin/src/aes_encryption.rs` and `lib.rs`,
  and renamed `test_aes_non_deterministic_encryption` to
  `test_aes_encrypt_collapses_to_deterministic` to pin the actual behavior.
  No code/behavior change; documentation only.

### Removed

- Per-plugin `build.rs` files (no longer needed without cbindgen)
- Per-plugin `include/` directories (replaced by shared header)
- `cbindgen` build dependency
