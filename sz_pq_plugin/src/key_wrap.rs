//! ML-KEM-1024 (FIPS 203) wrapping of the 256-bit data key.
//!
//! The data key never travels or rests in the clear. An operator generates an
//! ML-KEM-1024 key pair once; anyone holding only the public *encapsulation*
//! key can wrap a data key, and only the holder of the *decapsulation* key
//! (the plugin at init time) can unwrap it.
//!
//! Wrapped-key layout (`WRAPPED_KEY_LEN` bytes):
//!
//! ```text
//! ML-KEM-1024 ciphertext (1568) || AES-256-GCM-SIV(shared secret, data key) (32 + 16 tag)
//! ```
//!
//! The KEM shared secret is fresh per wrap, so the key-wrap AEAD uses a fixed
//! zero nonce. The KEM ciphertext is bound in as associated data.

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{MlKem1024, Seed};
use sz_common::{EncryptionError, Result};
use zeroize::{Zeroize, Zeroizing};

/// Size of the AES-256 data key in bytes.
pub const DATA_KEY_LEN: usize = 32;
/// Size of an ML-KEM decapsulation key seed (FIPS 203 `d || z`).
pub const DECAP_SEED_LEN: usize = 64;
/// Size of an ML-KEM-1024 encapsulation (public) key.
pub const ENCAP_KEY_LEN: usize = 1568;
/// Size of an ML-KEM-1024 ciphertext.
pub const KEM_CT_LEN: usize = 1568;
/// AES-GCM-SIV authentication tag size.
pub const TAG_LEN: usize = 16;
/// Size of a wrapped data key.
pub const WRAPPED_KEY_LEN: usize = KEM_CT_LEN + DATA_KEY_LEN + TAG_LEN;

const WRAP_LABEL: &[u8] = b"sz_pq_plugin/v1/data-key-wrap";

type EncapsulationKey = ml_kem::EncapsulationKey<MlKem1024>;
type DecapsulationKey = ml_kem::DecapsulationKey<MlKem1024>;

fn wrap_aad(kem_ct: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WRAP_LABEL.len() + kem_ct.len());
    aad.extend_from_slice(WRAP_LABEL);
    aad.extend_from_slice(kem_ct);
    aad
}

fn init_error(message: impl Into<String>) -> EncryptionError {
    EncryptionError::InitializationFailed {
        message: message.into(),
    }
}

/// Generate a new ML-KEM-1024 key pair.
///
/// Returns `(decapsulation seed, encapsulation key)`. The seed is the private
/// key; keep it secret.
pub fn generate_keypair() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let (dk, ek) = MlKem1024::generate_keypair();
    let mut seed = dk
        .to_seed()
        .ok_or_else(|| init_error("Generated ML-KEM key has no seed"))?;
    let seed_bytes = Zeroizing::new(seed.to_vec());
    seed.as_mut_slice().zeroize();
    Ok((seed_bytes, ek.to_bytes().to_vec()))
}

/// Generate a random 256-bit data key.
pub fn generate_data_key() -> Zeroizing<[u8; DATA_KEY_LEN]> {
    use aes_gcm_siv::aead::{Generate, Key};
    let mut key = Key::<Aes256GcmSiv>::generate();
    let mut out = Zeroizing::new([0u8; DATA_KEY_LEN]);
    out.copy_from_slice(&key);
    key.as_mut_slice().zeroize();
    out
}

/// Wrap `data_key` to the holder of the decapsulation key matching `encap_key`.
pub fn wrap_data_key(encap_key: &[u8], data_key: &[u8; DATA_KEY_LEN]) -> Result<Vec<u8>> {
    if encap_key.len() != ENCAP_KEY_LEN {
        return Err(init_error(format!(
            "Encapsulation key must be {ENCAP_KEY_LEN} bytes"
        )));
    }
    let ek = EncapsulationKey::new_from_slice(encap_key)
        .map_err(|_| init_error("Invalid ML-KEM-1024 encapsulation key"))?;
    let (kem_ct, mut shared) = ek.encapsulate();

    let cipher = Aes256GcmSiv::new(&shared);
    shared.as_mut_slice().zeroize();
    let aad = wrap_aad(&kem_ct);
    let sealed = cipher
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: data_key,
                aad: &aad,
            },
        )
        .map_err(|_| init_error("Data key wrap failed"))?;

    let mut wrapped = Vec::with_capacity(WRAPPED_KEY_LEN);
    wrapped.extend_from_slice(&kem_ct);
    wrapped.extend_from_slice(&sealed);
    Ok(wrapped)
}

/// Unwrap a data key using the ML-KEM-1024 decapsulation seed.
pub fn unwrap_data_key(decap_seed: &[u8], wrapped: &[u8]) -> Result<Zeroizing<[u8; DATA_KEY_LEN]>> {
    if decap_seed.len() != DECAP_SEED_LEN {
        return Err(init_error(format!(
            "Decapsulation key must be {DECAP_SEED_LEN} bytes"
        )));
    }
    if wrapped.len() != WRAPPED_KEY_LEN {
        return Err(init_error(format!(
            "Wrapped key must be {WRAPPED_KEY_LEN} bytes"
        )));
    }

    let mut seed = Seed::default();
    seed.copy_from_slice(decap_seed);
    let dk = DecapsulationKey::from_seed(seed);
    seed.as_mut_slice().zeroize();

    let (kem_ct, sealed) = wrapped.split_at(KEM_CT_LEN);
    let mut shared = dk
        .decapsulate_slice(kem_ct)
        .map_err(|_| init_error("Invalid ML-KEM-1024 ciphertext"))?;
    let cipher = Aes256GcmSiv::new(&shared);
    shared.as_mut_slice().zeroize();

    let aad = wrap_aad(kem_ct);
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::default(),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| init_error("Wrapped key does not match this decapsulation key"))?,
    );

    let mut key = Zeroizing::new([0u8; DATA_KEY_LEN]);
    key.copy_from_slice(&plain);
    Ok(key)
}

/// Lower-case hex encoding (for the key tool's output).
pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wrap_unwrap_round_trip() {
        let (seed, ek) = generate_keypair().unwrap();
        assert_eq!(seed.len(), DECAP_SEED_LEN);
        assert_eq!(ek.len(), ENCAP_KEY_LEN);

        let data_key = generate_data_key();
        let wrapped = wrap_data_key(&ek, &data_key).unwrap();
        assert_eq!(wrapped.len(), WRAPPED_KEY_LEN);

        let unwrapped = unwrap_data_key(&seed, &wrapped).unwrap();
        assert_eq!(*unwrapped, *data_key);
    }

    #[test]
    fn test_wrap_is_randomized() {
        let (_, ek) = generate_keypair().unwrap();
        let data_key = generate_data_key();
        let a = wrap_data_key(&ek, &data_key).unwrap();
        let b = wrap_data_key(&ek, &data_key).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn test_unwrap_with_wrong_decap_key_fails() {
        let (_, ek) = generate_keypair().unwrap();
        let (other_seed, _) = generate_keypair().unwrap();
        let wrapped = wrap_data_key(&ek, &generate_data_key()).unwrap();
        assert!(matches!(
            unwrap_data_key(&other_seed, &wrapped),
            Err(EncryptionError::InitializationFailed { .. })
        ));
    }

    #[test]
    fn test_unwrap_tampered_blob_fails() {
        let (seed, ek) = generate_keypair().unwrap();
        let wrapped = wrap_data_key(&ek, &generate_data_key()).unwrap();
        for idx in [0, KEM_CT_LEN - 1, KEM_CT_LEN, WRAPPED_KEY_LEN - 1] {
            let mut bad = wrapped.clone();
            bad[idx] ^= 0x01;
            assert!(unwrap_data_key(&seed, &bad).is_err(), "byte {idx}");
        }
    }

    #[test]
    fn test_length_validation() {
        let (seed, ek) = generate_keypair().unwrap();
        let data_key = generate_data_key();
        assert!(wrap_data_key(&ek[1..], &data_key).is_err());
        let wrapped = wrap_data_key(&ek, &data_key).unwrap();
        assert!(unwrap_data_key(&seed[1..], &wrapped).is_err());
        assert!(unwrap_data_key(&seed, &wrapped[1..]).is_err());
    }

    #[test]
    fn test_invalid_encap_key_rejected() {
        // FIPS 203 modulus check: coefficients >= q (0xFFF) are invalid.
        let bad = vec![0xFFu8; ENCAP_KEY_LEN];
        assert!(wrap_data_key(&bad, &generate_data_key()).is_err());
    }

    #[test]
    fn test_to_hex() {
        assert_eq!(to_hex(&[0x00, 0x0a, 0xff]), "000aff");
        assert_eq!(to_hex(&[]), "");
    }
}
