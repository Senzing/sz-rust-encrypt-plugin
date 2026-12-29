# Senzing Common Library

What the encryption plugins in this repository share.

| Module | |
| --- | --- |
| `session_interface` | The C interface to Senzing V5: the `SessionEncryption` trait, `SessionSettings` and `declare_session_interface!`, which exports `SzEncryption_GetApi` |
| `errors` | `EncryptionError`; each kind maps to a code of the interface |
| `hex` | `decode_hex_secret` and `decode_hex_key`: no unwiped copy of a key, and no error that quotes it |
| `key_ring` | Value keys by ID, so the key can be replaced while a repository is in use |
| `session_cipher` (feature `session-cipher`) | The AES-256-GCM-SIV format of the AES and post-quantum plugins |

[The main README](../README.md) shows how to write a plugin with it. `include/sz_encrypt_plugin.h` is generated from
this crate.
