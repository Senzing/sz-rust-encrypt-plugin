# Post-Quantum Encryption Plugin for Senzing

Encrypts Senzing data fields with **AES-256-GCM-SIV** and delivers the data key
wrapped with **ML-KEM-768** (FIPS 203).

## Why this is post-quantum safe

- **Data**: AES-256 keeps about 128-bit security against Grover's algorithm,
  which is why NIST and CNSA 2.0 keep it for the quantum era. GCM-SIV adds
  authentication (tampering is detected) and nonce-misuse resistance.
- **Key delivery**: quantum computers break RSA and elliptic-curve key
  exchange, not AES. The data key is therefore wrapped with ML-KEM-768, so it
  never travels or rests in the clear under a quantum-vulnerable scheme.

ML-KEM is not used per field: it is randomized (so deterministic matching
would break) and adds ~1.1 KB to every value.

## Modes

| Mode                      | Nonce              | Stored bytes after `ENC:` (base64) |
| ------------------------- | ------------------ | ---------------------------------- |
| `encrypt_deterministic()` | fixed (zero)       | `ciphertext ‖ tag(16)`             |
| `encrypt()`               | random, 12 bytes   | `nonce ‖ ciphertext ‖ tag(16)`     |

A fixed nonce under GCM-SIV leaks only whether two plaintexts are equal, which
is what hashed / indexed fields need. Each mode authenticates its own
associated data, so a value never decrypts in the wrong mode.

Stored size for a 20-byte value: 52 characters deterministic, 68 randomized
(the AES-256-CBC plugin stores 68 for both).

## Keys

```bash
cargo build --release -p sz_pq_plugin
target/release/sz_pq_keytool keygen
# SZ_PQ_DECAP_KEY=<128 hex>    private: only the Senzing process gets this
# SZ_PQ_ENCAP_KEY=<2368 hex>   public
target/release/sz_pq_keytool wrap <SZ_PQ_ENCAP_KEY>
# SZ_PQ_WRAPPED_KEY=<2272 hex> safe to store or ship
```

The plugin reads `SZ_PQ_DECAP_KEY` and `SZ_PQ_WRAPPED_KEY` at init, unwraps
the data key and zeroizes the intermediate material.

To move an existing data key to a new key pair, run `wrap` with
`SZ_PQ_DATA_KEY=<64 hex>` set; without it, `wrap` generates a new random key.

Wrapped key layout: `ML-KEM-768 ciphertext (1088) ‖ AES-256-GCM-SIV(shared secret, data key) (48)`,
with the KEM ciphertext bound in as associated data.

## Caveats

- Data encrypted by the AES-256-CBC plugin is not readable by this plugin;
  the signature differs (`AES256_GCM_SIV_MLKEM768_v1.0`), so Senzing refuses
  to mix them.
- The decapsulation key comes from the environment. In production, source it
  from an HSM or secrets manager.
