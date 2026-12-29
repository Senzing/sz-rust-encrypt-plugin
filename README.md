# Senzing Rust Encryption Plugins

Example encryption plugins for Senzing V5, in Rust. A plugin is a C-compatible shared library that Senzing loads at
runtime to encrypt the values it stores. Use these to write your own, and read
[What a plugin does and does not protect](#what-a-plugin-does-and-does-not-protect) first.

| Plugin | Library | Use |
| --- | --- | --- |
| [Post-quantum](sz_pq_plugin/README.md) | `sz_pq_encrypt_plugin` | AES-256-GCM-SIV, keys wrapped with ML-KEM-1024 |
| [AES](sz_aes_plugin/README.md) | `sz_aes_encrypt_plugin` | AES-256-GCM-SIV |
| [AES, V4 format](sz_aes_v4_plugin/README.md) | `sz_aes_v4_encrypt_plugin` | A repository that Senzing V4 encrypted with the AES example plugin |
| [Dummy](sz_dummy_plugin/README.md) | `sz_dummy_encrypt_plugin` | Tests only: not encryption |

This branch is for Senzing V5. Plugins for Senzing V4 are on `main`; V5 does not load them. See
[Moving a V4 plugin to V5](#moving-a-v4-plugin-to-v5).

## Quick start

```bash
cargo build --release --workspace
cargo test --workspace
```

The libraries are in `target/release/` (`.so` on Linux, `.dylib` on macOS). Put that directory on the library path and
name the plugin and its keys in the engine settings. The keys below are for a trial only:

```json
{
  "DATA_ENCRYPTION": {
    "ENCRYPTION_PLUGIN_NAME": "sz_aes_encrypt_plugin",
    "ENCRYPTION_KEY": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "ENCRYPTION_HASH_KEY": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
  }
}
```

`examples/test_plugin.c` loads a plugin the way Senzing does. To run it on all of them:

```bash
cmake -S . -B build && cmake --build build --target run_all_tests
```

## The interface

A plugin exports one function, `SzEncryption_GetApi`. It returns a table of functions (`SzEncryptionPluginApi` in
[include/sz_encrypt_plugin.h](include/sz_encrypt_plugin.h)). `open` gets the settings of one session and returns a
handle, and every other call names the handle, so sessions with different keys run side by side in one process.

| Rule | |
| --- | --- |
| Keys | From the settings (the `DATA_ENCRYPTION` group), never the environment, which all sessions share |
| Data | Bytes in, bytes out. NUL is allowed, and there is no terminator |
| Output | The plugin's choice. For a new format, return raw bytes: no prefix and no base64, which only cost space. A plugin that comes from V4 keeps its output exactly as it was |
| Small buffer | `-5`, the size needed in `*result_size`, nothing written |
| Threads | Any call, on any handle, at any time |
| Handles | Never reused. A closed handle is refused |
| Error text | Never contains the data, a key or a stored signature |

Senzing tests a plugin when it opens a session, with random UTF-8 text of several sizes: each value must come back
unchanged, the output must not be the input, the deterministic call must give one output for each input, and a small
buffer must follow the rule above. A plugin that fails is refused.

The same test shows whether the output is printable ASCII (0x20 to 0x7E). For a store with text columns, Senzing keeps
such output as it is and base64-encodes any other. A new repository records which, so a plugin's output must not change
from one to the other while the repository exists: where it was ASCII, a value that comes out as anything else is refused
and not stored.

| Code | Meaning |
| --- | --- |
| 0 | Success |
| -1 | Any failure without a code of its own |
| -5 | The output buffer is too small |
| -20 | The plugin cannot go on, or the handle is not open |
| -30 | The signature belongs to another key or format |
| -40 | The data does not decrypt |
| -50 | A service the plugin needs did not answer. Senzing may try again |

**The deterministic output can never change** while a repository exists. The engine derives its keys and references
from it, so a new hash key means loading the data again. Use a random hash key, keep it wrapped by a KMS key, and
rotate the KMS key. Never use a passphrase.

**The value key can change** while the repository is in use, in the AES and post-quantum plugins. They use separate
keys and these settings (keys in hex):

| Setting | AES | Post-quantum |
| --- | --- | --- |
| `ENCRYPTION_KEY` | Value key | ML-KEM-1024 seed that unwraps the other keys |
| `ENCRYPTION_WRAPPED_KEY` | | Value key, wrapped |
| `ENCRYPTION_HASH_KEY` | Hash key | Hash key, wrapped |
| `ENCRYPTION_KEY_ID` | ID of the value key, 0-255, default 0 | Same |
| `ENCRYPTION_PREVIOUS_KEYS` | Earlier value keys, for reading: `id:key,id:key` | Same, wrapped |

To replace the value key, give the new key a new ID and move the old one to `ENCRYPTION_PREVIOUS_KEYS`. Remove the old
one only when no stored value uses it.

## Moving a V4 plugin to V5

Senzing V5 loads only plugins with the interface above. It refuses a plugin that has only the eight `G2Encryption_*`
functions of V4.

Your stored data does not change, and must not. In your own plugin:

1. Keep the cipher, the key, the output of both encrypt functions and the signature exactly as they are, byte for
   byte, with any prefix and base64 the plugin adds.
2. Replace the eight `G2Encryption_*` functions with the table.
3. Read the key from the settings of `open`. If a V4 plugin got it from the environment, move it to the settings.
4. Test against values that the V4 plugin wrote: the new one must decrypt them, and must encrypt the same input to the
   same bytes (for a random IV, only decrypt).

`sz_aes_v4_plugin` is the AES example plugin of V4 (up to v0.6.1) after these steps. Its tests hold values that v0.6.1
wrote.

Keep the V4 settings `BASE64_ENCODING` and `SHOULD_ENCRYPT_HASH_TYPE_FIELDS` as they were, too. Senzing V5 reads
`BASE64_ENCODING` only when it first opens a repository from V4. It checks the setting against a stored value and
records the result.

## Writing your own plugin

Start from `sz_dummy_plugin`. A plugin is a crate with one source file:

```toml
[lib]
name = "sz_my_encrypt_plugin"
crate-type = ["cdylib", "rlib"]  # cdylib = the plugin, rlib = for Rust tests

[dependencies]
sz_common = { workspace = true }
```

```rust
use sz_common::{Result, SecretBytes, SessionEncryption, SessionSettings, decode_hex_key};

pub struct MySession {
    key: SecretBytes<32>, // wiped on drop
}

impl SessionEncryption for MySession {
    fn open(settings: &SessionSettings) -> Result<Self> {
        const SETTING: &str = "ENCRYPTION_KEY";
        Ok(Self { key: decode_hex_key(settings.require(SETTING)?, SETTING)? })
    }
    fn signature(&self) -> &str { "MY_ALG_v1" }
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> { todo!() }
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> { todo!() }
    fn encrypt_deterministic(&self, plaintext: &[u8]) -> Result<Vec<u8>> { todo!() }
    fn decrypt_deterministic(&self, ciphertext: &[u8]) -> Result<Vec<u8>> { todo!() }
}

sz_common::declare_session_interface!(MySession);
```

- The signature is at most 25 bytes. Senzing stores it with the repository and refuses a plugin that does not accept
  it. Let it name the hash key (as `sz_common::session_cipher` does), so that a wrong key is refused at the start.
- Report data that does not decrypt as `EncryptionError::DecryptionFailed`, and a service that did not answer as
  `EncryptionError::Unavailable`.
- Test through `SessionSettings::from_pairs`. No environment is needed.

After a change to the interface in `sz_common`, regenerate the header:

```bash
cbindgen --config sz_common/cbindgen.toml --crate sz_common --output include/sz_encrypt_plugin.h
```

## What a plugin does and does not protect

The AES and post-quantum plugins use AES-256-GCM-SIV. Someone who reads the stored data without the keys learns no
values, but does learn this:

- **The exact length of every value.** Values are not padded: padding costs space in every row.
- **Which deterministic values are equal**, across all deterministic fields and rows. The engine needs this to find a
  value, and the interface does not say which field a value belongs to.

Someone who can also change the stored data cannot edit a value without the change being noticed, but **can copy a
valid value to another row or field** (of the same kind, value or deterministic): that decrypts without an error.
Access to the database must still be controlled.

Also know that:

- **The signature does not cover the value key.** It names the hash key, so a wrong hash key is refused at the start. A
  wrong value key shows only when a value is decrypted.
- **Keys are wiped when the session closes, not when the process exits** with a session still open. Until then they
  are in the memory of the process, and so in a core dump. The settings that hold them are the application's to
  protect.
- The V4 format has weaknesses of its own: see [its README](sz_aes_v4_plugin/README.md).
- The dummy plugin protects nothing.

## Layout

| Path | |
| --- | --- |
| `include/sz_encrypt_plugin.h` | The C header, generated from `sz_common` |
| `sz_common` | The interface (`session_interface`), key decoding (`hex`), key IDs (`key_ring`) and the AES-256-GCM-SIV format (`session_cipher`) |
| `sz_*_plugin` | The plugins, each an independent library |
| `examples/test_plugin.c` | Loads a plugin through the C interface and checks it |

## License

Apache-2.0. See [LICENSE](LICENSE).
