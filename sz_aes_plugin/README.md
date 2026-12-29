# AES Encryption Plugin for Senzing

AES-256-GCM-SIV (RFC 8452), with the keys in the settings, in hex. Output is binary.

| | |
| --- | --- |
| Library | `sz_aes_encrypt_plugin` |
| Settings | `ENCRYPTION_KEY`, `ENCRYPTION_HASH_KEY`, and to replace the value key `ENCRYPTION_KEY_ID` and `ENCRYPTION_PREVIOUS_KEYS`. See [The interface](../README.md#the-interface) |
| Signature | `AES256GCMSIV_v2_` and a check value of the hash key |
| Size | A value grows by 29 bytes (key ID, nonce, tag), a deterministic value by 16 (tag) |

Generate each key at random, for example with `openssl rand -hex 32`, and keep them in a secrets manager.

This plugin does not read what the AES plugin for Senzing V4 wrote. For that, use
[`sz_aes_v4_plugin`](../sz_aes_v4_plugin/README.md).

[What a plugin does and does not protect](../README.md#what-a-plugin-does-and-does-not-protect) applies.
