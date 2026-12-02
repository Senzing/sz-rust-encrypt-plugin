# Post-Quantum Encryption Plugin for Senzing

Encrypts Senzing data fields with **AES-256-GCM-SIV** and delivers the data key
wrapped with **ML-KEM-1024** (FIPS 203).

## Why this is post-quantum safe

- **Data**: AES-256 keeps about 128-bit security against Grover's algorithm,
  which is why NIST and CNSA 2.0 keep AES-256 for the quantum era. GCM-SIV
  adds authentication (tampering is detected) and nonce-misuse resistance.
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

## Modes

Values are PKCS#7-padded to a 16-byte multiple before sealing.

| Mode                      | Nonce            | Plugin output after `ENC:` (base64) |
| ------------------------- | ---------------- | ----------------------------------- |
| `encrypt_deterministic()` | fixed (zero)     | `ciphertext ‖ tag(16)`              |
| `encrypt()`               | random, 12 bytes | `nonce ‖ ciphertext ‖ tag(16)`      |

What a stored value reveals:

- its length rounded up to 16 bytes (same as the AES-256-CBC plugin);
- for deterministic fields, whether two values are equal — which hashed /
  indexed fields need. This holds across all deterministic fields, because the
  plugin API does not say which field a value belongs to.

Each mode authenticates its own associated data, so a value never decrypts in
the wrong mode.

Plugin output for a 20-byte value: 68 characters deterministic, 84 randomized.
The engine stores more than that: it adds its own prefix and, with
`BASE64_ENCODING` on (the default), base64-encodes the plugin output again.
Size database columns from real output, not from these numbers.

## Keys

```bash
cargo build --release -p sz_pq_plugin
keys="$(target/release/sz_pq_keytool keygen)" || exit 1
# SZ_PQ_DECAP_KEY=<128 hex>    private: only the Senzing processes get this
# SZ_PQ_ENCAP_KEY=<3136 hex>   public
eval "$(printf '%s\n' "$keys" | grep -v '^#' | sed 's/^/export /')"
wrapped="$(target/release/sz_pq_keytool wrap "$SZ_PQ_ENCAP_KEY")" || exit 1
export "$wrapped"
# SZ_PQ_WRAPPED_KEY=<3232 hex>
```

- `wrap` creates a **new** random data key each time. Run it once and give
  every Senzing process the same `SZ_PQ_WRAPPED_KEY`; processes with different
  data keys cannot read each other's data or match each other's records.
- The wrapped key is confidential without the decapsulation key, but it is not
  authenticated: anyone with the public key can make a valid one. Store and
  ship it where it cannot be tampered with.
- The plugin reads `SZ_PQ_DECAP_KEY` and `SZ_PQ_WRAPPED_KEY` at init, unwraps
  the data key, and wipes the ML-KEM private key and intermediate key material
  on drop.

To rotate the ML-KEM key pair without re-encrypting data, keep the current
`SZ_PQ_DECAP_KEY` and `SZ_PQ_WRAPPED_KEY` in the environment and run:

```bash
target/release/sz_pq_keytool rewrap <NEW_SZ_PQ_ENCAP_KEY>   # prints the new SZ_PQ_WRAPPED_KEY
```

Wrapped key layout: `ML-KEM-1024 ciphertext (1568) ‖ AES-256-GCM-SIV(shared secret, data key) (48)`,
with the KEM ciphertext bound in as associated data.

## Caveats

- Data encrypted by the AES-256-CBC plugin is not readable by this plugin;
  the signature differs (`AES256GCMSIV_MLKEM1024_v1`), so Senzing refuses to
  mix them.
- The decapsulation key comes from the environment and stays there for the
  life of the process. In production, source it from an HSM or secrets
  manager.
