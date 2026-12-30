# Post-Quantum Encryption Plugin for Senzing

Encrypts Senzing data fields with **AES-256-GCM-SIV** and delivers the data key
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

## Modes

Every value, including the empty string, is PKCS#7-padded to a 16-byte
multiple before sealing, so every stored value is authenticated.

| Mode                      | Nonce            | Plugin output after `ENC:` (base64) |
| ------------------------- | ---------------- | ----------------------------------- |
| `encrypt_deterministic()` | fixed (zero)     | `ciphertext ‖ tag(16)`              |
| `encrypt()`               | random, 12 bytes | `nonce ‖ ciphertext ‖ tag(16)`      |

What a stored value reveals:

- its length rounded up to 16 bytes (same as the AES-256-CBC plugin);
- for deterministic fields, whether two values are equal — which hashed /
  indexed fields need. This holds across all deterministic fields, because the
  plugin API does not say which field a value belongs to.

What is and isn't detected:

- Any edit to a stored value fails authentication.
- Each mode authenticates its own associated data, so a value never decrypts
  in the wrong mode.
- The associated data has no row or field context (the plugin API passes
  none), so a valid value copied to another row or field of the same mode
  decrypts without error.

The fixed nonce means all deterministic values share one derived key. RFC 8452
bounds its use to about 2^48 blocks — on the order of 10^14 values per data
key, far above any repository's size.

## Sizes

Plugin output for a 20-byte value: 68 characters deterministic, 84 randomized.
Deterministic output is the same length as the AES-256-CBC plugin's; randomized
output is 12 bytes longer before base64 (a 12-byte nonce plus a 16-byte tag
instead of a 16-byte IV), so a column that just fit AES-CBC values can overflow.

The engine stores more than the plugin output: it adds its own prefix and,
with `BASE64_ENCODING` on (the default), base64-encodes the output again. With
hash-field encryption on (the default), a 40-hex `FEAT_HASH` or `ENT_SRC_KEY`
becomes about 130 characters, more than the stock `VARCHAR(40)` columns hold on
PostgreSQL, MSSQL and Oracle (as with the AES-256-CBC plugin). Widen those
columns or turn hash-field encryption off, and size columns from real output.

## Signature

The plugin signature is `GCMSIV_MLKEM1024_` followed by an 8-hex key check
value derived from the data key: 25 characters, the most the engine stores
(`SYS_VARS.VAR_VALUE VARCHAR(25)`). The engine records it when a repository is
first used and refuses any later process whose signature differs, so a
process started with a different data key fails at startup instead of
silently writing data the others cannot match or read. `sz_pq_keytool` prints
the signature for the data key it wraps.

## Keys

Run the commands from the workspace root after
`cargo build --release -p sz_pq_plugin`. The tool prints `NAME=value` lines on
stdout and notes on stderr.

- `keygen` prints a new key pair: `SZ_PQ_DECAP_KEY` (private, 128 hex) and
  `SZ_PQ_ENCAP_KEY` (public, 3136 hex).
- `wrap <SZ_PQ_ENCAP_KEY>` prints `SZ_PQ_WRAPPED_KEY` (3232 hex) for a **new**
  random data key, and its signature.
- `rewrap <NEW_SZ_PQ_ENCAP_KEY>` reads the current `SZ_PQ_DECAP_KEY` and
  `SZ_PQ_WRAPPED_KEY` from the environment and prints a `SZ_PQ_WRAPPED_KEY`
  for the same data key under the new key pair.

Set up once, then store `SZ_PQ_DECAP_KEY` in a secrets manager and give every
Senzing process sharing the repository the same `SZ_PQ_DECAP_KEY` and
`SZ_PQ_WRAPPED_KEY`:

```bash
eval "$(target/release/sz_pq_keytool keygen | sed 's/^/export /')"
export "$(target/release/sz_pq_keytool wrap "$SZ_PQ_ENCAP_KEY")"
```

That puts the private key in your shell's environment, which suits a trial.
For production, write the output to your secrets manager instead.

To rotate the key pair without re-encrypting data, keep the current
`SZ_PQ_DECAP_KEY` and `SZ_PQ_WRAPPED_KEY` exported and generate the new pair
into separate variables, so the current keys are not overwritten:

```bash
new_keys="$(target/release/sz_pq_keytool keygen)"
new_decap="$(printf '%s\n' "$new_keys" | sed -n 's/^SZ_PQ_DECAP_KEY=//p')"
new_encap="$(printf '%s\n' "$new_keys" | sed -n 's/^SZ_PQ_ENCAP_KEY=//p')"
new_wrapped="$(target/release/sz_pq_keytool rewrap "$new_encap" | sed -n 's/^SZ_PQ_WRAPPED_KEY=//p')"
```

Deploy `new_decap` and `new_wrapped` together as the new `SZ_PQ_DECAP_KEY`
and `SZ_PQ_WRAPPED_KEY`. The signature is unchanged, because the data key is.

Notes:

- The wrapped key is confidential without the decapsulation key, but it is
  not authenticated: anyone with the public key can make a valid one. Store
  and ship it where it cannot be tampered with. (A substituted key changes the
  signature, so an existing repository refuses it, unless the attacker can also
  edit the signature stored in the repository. A new repository has none to
  compare with.)
- Keys come only from the environment. The engine's `DATA_ENCRYPTION` key and
  IV settings are ignored.
- Wrapped key layout: `ML-KEM-1024 ciphertext (1568) ‖ AES-256-GCM-SIV(shared
  secret, data key) (48)`, with the KEM ciphertext bound in as associated data.

## Memory hygiene

Key material is wiped on drop where the code controls it: the decoded keys,
the ML-KEM decapsulation key, the shared secrets and the AES-GCM-SIV key
schedule (built once at init and kept on the heap). This is best-effort:
copies the compiler makes when values are moved, and temporaries inside the
`ml-kem` crate, can remain in memory, and the keys also stay in the process
environment for the life of the process.

## Caveats

- Data encrypted by the AES-256-CBC plugin is not readable by this plugin;
  the signatures differ, so Senzing refuses to mix them.
- Like the other plugins in this repository, the plugin keeps one instance per
  process: every repository a process opens uses the same keys, and closing
  the plugin for one engine configuration closes it for all of them.
