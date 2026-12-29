# AES Encryption Plugin with the V4 Format

For a repository that Senzing V4 encrypted with the AES example plugin (up to v0.6.1). It reads and writes the same
bytes through the interface of V5, so the stored data stays as it is. It is also the example of how to
[move your own V4 plugin to V5](../README.md#moving-a-v4-plugin-to-v5).

For a new repository, use [`sz_aes_plugin`](../sz_aes_plugin/README.md).

| | |
| --- | --- |
| Library | `sz_aes_v4_encrypt_plugin` |
| `ENCRYPTION_KEY` | The value of `SZ_AES_KEY` in V4: 64 hex characters |
| `ENCRYPTION_INITIALIZATION_VECTOR` | The value of `SZ_AES_IV` in V4: 32 hex characters |
| Signature | `AES256_CBC_v1.0` |
| Output | ASCII: `ENC:` and the base64 of `IV (16) ‖ AES-256-CBC(value, PKCS#7 padding)`. An empty value is `ENC:` |

Both settings must be the ones V4 used. The key decides whether a value can be read. The IV decides whether a value
that is stored again is the same, and the engine finds values by comparing them. V4 also took a `+` in place of the
first digit of a hex pair; write such a pair with a `0`.

As in V4, a value must be UTF-8 text, and one NUL byte at its end is dropped.

## Weaknesses of this format

They cannot be fixed without encrypting the data again:

- One fixed IV: equal values look equal in every field, and so do equal beginnings of values.
- No authentication: an edited value can give wrong data without an error. A wrong key is noticed because the
  result is almost never UTF-8 text.
- The signature names only the format, so it does not notice another key or IV.
