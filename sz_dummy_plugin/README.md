# Dummy Encryption Plugin for Senzing

**Not encryption.** For tests, and as the smallest example of a plugin.

| | |
| --- | --- |
| Library | `sz_dummy_encrypt_plugin` |
| `ENCRYPTION_KEY` | Optional, any even number of hex characters |
| Signature | `DUMMY_XOR_v2.0` |

- With a key, the data is XORed with it. The output is binary.
- Without one, the data stays readable, so that a test can compare what is stored. `%` and every byte that is not
  printable ASCII become `%` and two hex digits, so the output is ASCII.

The output starts with `ENC:`, or with `DET:` for a deterministic value, so a test sees a value that was never
encrypted or that the other call wrote.
