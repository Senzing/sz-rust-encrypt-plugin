# Post-Quantum Encryption Plugin for Senzing

Encrypts Senzing data fields with **AES-256-GCM-SIV** and gets its keys
wrapped with **ML-KEM-1024** (FIPS 203).

## Why this is post-quantum safe

- **Data**: AES-256 keeps about 128-bit security against Grover's algorithm,
  which is why NIST and CNSA 2.0 keep AES-256 for the quantum era. GCM-SIV
  adds authentication and nonce-misuse resistance.
- **Key delivery**: quantum computers break RSA and elliptic-curve key
  exchange, not AES. The data key is therefore wrapped with ML-KEM-1024 (NIST
  security category 5), so it never travels or rests in the clear under a
  quantum-vulnerable scheme.

Both choices are the ones NSA's CNSA 2.0 suite names: AES-256 for symmetric
encryption and ML-KEM-1024 for key establishment. Some other agencies
recommend hybrid (classical + ML-KEM) key establishment; this plugin uses
ML-KEM-1024 alone, as CNSA 2.0 does.

ML-KEM is not used per field: it is randomized (so deterministic matching
would break) and adds ~1.6 KB to every value.

## What it stores

Output is binary. `sz_common::session_cipher` has the format.

| Kind | Nonce | Stored | Grows by |
| --- | --- | --- | --- |
| Value | random, 12 bytes | `key ID (1) ‖ nonce ‖ ciphertext ‖ tag (16)` | 29 bytes |
| Deterministic value | fixed | `ciphertext ‖ tag (16)` | 16 bytes |

Any edit to a stored value is noticed, and a value never decrypts as the other kind.
[What a plugin does and does not protect](../README.md#what-a-plugin-does-and-does-not-protect) has the rest.

All deterministic values share one nonce and so one derived key. RFC 8452 bounds its use to about 2^48 blocks, on the
order of 10^14 values, far above any repository's size.

## Settings

| Setting | Value (hex) |
| --- | --- |
| `ENCRYPTION_KEY` | The private ML-KEM-1024 key (seed), 128 characters |
| `ENCRYPTION_WRAPPED_KEY` | The value key, wrapped, 3232 characters |
| `ENCRYPTION_HASH_KEY` | The hash key, wrapped. A different key from the value key |
| `ENCRYPTION_KEY_ID`, `ENCRYPTION_PREVIOUS_KEYS` | To replace the value key: see [The interface](../README.md#the-interface) |

The signature is `GCMSIV_MLKEM_v2_` and a check value of the hash key, so the engine refuses a session with another
hash key.

## Keys

`sz_pq_keytool` makes the keys. Build it with `cargo build --release -p sz_pq_plugin` and run it from the workspace
root. It prints `NAME=value` lines on stdout and notes on stderr.

| Command | Prints |
| --- | --- |
| `keygen` | A new key pair: `SZ_PQ_DECAP_KEY` (private: the setting `ENCRYPTION_KEY`) and `SZ_PQ_ENCAP_KEY` (public) |
| `wrap <SZ_PQ_ENCAP_KEY>` | `SZ_PQ_WRAPPED_KEY`: a **new** random key, wrapped |
| `rewrap <new SZ_PQ_ENCAP_KEY>` | `SZ_PQ_WRAPPED_KEY`: the **same** key for the new key pair. Reads the current `SZ_PQ_DECAP_KEY` and `SZ_PQ_WRAPPED_KEY` from its environment |

For a new repository, run `keygen` once and `wrap` twice, for `ENCRYPTION_WRAPPED_KEY` and `ENCRYPTION_HASH_KEY`. Keep
the output in a secrets manager; every session on the repository needs the same hash key.

To replace the key pair, run `keygen` for the new pair, `rewrap` each wrapped key to it, and change all the settings
together. No stored data changes.

A wrapped key is confidential without the private key, but it is not authenticated: anyone with the public key can make
a valid one. Keep it where it cannot be changed.

Layout of a wrapped key: `ML-KEM-1024 ciphertext (1568) ‖ AES-256-GCM-SIV(shared secret, key) (48)`, with the KEM
ciphertext bound in as associated data.

## Memory

Keys are wiped when the session closes, where the code controls them: the decoded keys, the private key, the shared
secrets and the AES-GCM-SIV key schedule. This is best effort: copies the compiler makes when values move, and
temporaries inside the `ml-kem` crate, can stay in memory.
