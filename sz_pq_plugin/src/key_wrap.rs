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
/// Hex characters of the key check value appended to the plugin signature.
pub const KEY_CHECK_HEX_LEN: usize = 8;

const WRAP_LABEL: &[u8] = b"sz_pq_plugin/v1/data-key-wrap";
const KEY_CHECK_LABEL: &[u8] = b"sz_pq_plugin/v1/key-check";
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// A data key on the heap, so moves copy only the pointer; wiped on drop.
pub type DataKey = Box<Zeroizing<[u8; DATA_KEY_LEN]>>;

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

fn new_data_key() -> DataKey {
    Box::new(Zeroizing::new([0u8; DATA_KEY_LEN]))
}

/// Decode hex into an exact-size, wiped-on-drop buffer.
///
/// Unlike `sz_common::parse_hex_string`, the buffer never reallocates (so no
/// unwiped partial copies are freed), only ASCII hex digits are accepted, and
/// error messages never contain the value. `name` labels the value in errors.
pub fn decode_hex_secret(hex: &str, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let digits = hex.as_bytes();
    if digits.is_empty() || digits.len() & 1 != 0 {
        return Err(init_error(format!(
            "{name} must be a non-empty, even number of hex characters"
        )));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
    for pair in digits.as_chunks::<2>().0 {
        let nibble = |c: u8| {
            char::from(c)
                .to_digit(16)
                .ok_or_else(|| init_error(format!("{name} contains a non-hex character")))
        };
        let byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        out.push(u8::try_from(byte).map_err(|_| init_error(format!("{name} is not hex")))?);
    }
    Ok(out)
}

/// Lower-case hex encoding (for the key tool's output and key check values).
pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(HEX_DIGITS[usize::from(b >> 4)]));
        s.push(char::from(HEX_DIGITS[usize::from(b & 0x0f)]));
    }
    s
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
pub fn generate_data_key() -> DataKey {
    use aes_gcm_siv::aead::{Generate, Key};
    let mut key = Key::<Aes256GcmSiv>::generate();
    let mut out = new_data_key();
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
pub fn unwrap_data_key(decap_seed: &[u8], wrapped: &[u8]) -> Result<DataKey> {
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

    let mut key = new_data_key();
    key.copy_from_slice(&plain);
    Ok(key)
}

/// Re-wrap the data key inside `wrapped` to a new encapsulation key, so a
/// key-pair rotation keeps existing data readable.
pub fn rewrap_data_key(decap_seed: &[u8], wrapped: &[u8], new_encap_key: &[u8]) -> Result<Vec<u8>> {
    let data_key = unwrap_data_key(decap_seed, wrapped)?;
    wrap_data_key(new_encap_key, &data_key)
}

/// Key check value: identifies a data key without revealing it.
///
/// It is the first bytes of an AES-256-GCM-SIV tag over an empty message with
/// its own associated data, so it is never a valid field ciphertext.
pub fn key_check_value(cipher: &Aes256GcmSiv) -> Result<String> {
    let tag = cipher
        .encrypt(
            &Nonce::default(),
            Payload {
                msg: b"",
                aad: KEY_CHECK_LABEL,
            },
        )
        .map_err(|_| init_error("Key check value failed"))?;
    Ok(to_hex(&tag[..KEY_CHECK_HEX_LEN / 2]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::FromSeed;
    use sha3::{Digest, Sha3_256};

    /// Seed of the IETF LAMPS ML-KEM-1024 example private key
    /// (draft-ietf-lamps-kyber-certificates): bytes 0x00..=0x3f.
    fn reference_seed() -> Vec<u8> {
        (0u8..64).collect()
    }

    #[test]
    fn test_ml_kem_1024_reference_key() {
        // SHA3-256 of the encapsulation key in the same draft's ML-KEM-1024
        // example public key, the reference key the ml-kem crate ships.
        const EK_SHA3_256: &str =
            "61349e5c131a7e116a0463861d7d18663c5627c38c7147ddaadfd48acd7a4535";
        let mut seed = Seed::default();
        seed.copy_from_slice(&reference_seed());
        let (_, ek) = MlKem1024::from_seed(&seed);
        let ek = ek.to_bytes();
        assert_eq!(ek.len(), ENCAP_KEY_LEN);
        assert_eq!(to_hex(&Sha3_256::digest(ek.as_slice())), EK_SHA3_256);
    }

    #[test]
    fn test_aes_256_gcm_siv_rfc8452_vector() {
        // RFC 8452 Appendix C.2: 16-byte plaintext, no AAD.
        let mut key = [0u8; 32];
        key[0] = 1;
        let mut nonce = Nonce::default();
        nonce[0] = 3;
        let mut plaintext = [0u8; 16];
        plaintext[0] = 1;
        let ct = Aes256GcmSiv::new(&key.into())
            .encrypt(&nonce, plaintext.as_slice())
            .unwrap();
        assert_eq!(
            to_hex(&ct),
            "85a01b63025ba19b7fd3ddfc033b3e76c9eac6fa700942702e90862383c6c366"
        );
    }

    /// Fixed-input known answer for the wrapped-key format: the reference
    /// seed and data key 0x00..=0x1f. Pins the label, AAD and layout.
    #[test]
    fn test_unwrap_known_answer() {
        let wrapped = decode_hex_secret(KNOWN_WRAPPED_KEY, "KNOWN_WRAPPED_KEY").unwrap();
        let key = unwrap_data_key(&reference_seed(), &wrapped).unwrap();
        let expected: Vec<u8> = (0u8..32).collect();
        assert_eq!(key.as_slice(), expected.as_slice());
    }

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
    fn test_rewrap_keeps_data_key() {
        let (old_seed, old_ek) = generate_keypair().unwrap();
        let (new_seed, new_ek) = generate_keypair().unwrap();
        let data_key = generate_data_key();
        let old_wrapped = wrap_data_key(&old_ek, &data_key).unwrap();

        let new_wrapped = rewrap_data_key(&old_seed, &old_wrapped, &new_ek).unwrap();
        assert_eq!(
            *unwrap_data_key(&new_seed, &new_wrapped).unwrap(),
            *data_key
        );
        assert!(unwrap_data_key(&old_seed, &new_wrapped).is_err());
        assert!(rewrap_data_key(&new_seed, &old_wrapped, &new_ek).is_err());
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
    fn test_key_check_value() {
        let key = [7u8; DATA_KEY_LEN];
        let a = key_check_value(&Aes256GcmSiv::new(&key.into())).unwrap();
        assert_eq!(a.len(), KEY_CHECK_HEX_LEN);
        assert_eq!(a, key_check_value(&Aes256GcmSiv::new(&key.into())).unwrap());
        let other = key_check_value(&Aes256GcmSiv::new(&[8u8; DATA_KEY_LEN].into())).unwrap();
        assert_ne!(a, other);
    }

    #[test]
    fn test_hex_round_trip_and_strictness() {
        assert_eq!(to_hex(&[0x00, 0x0a, 0xff]), "000aff");
        assert_eq!(to_hex(&[]), "");
        assert_eq!(
            *decode_hex_secret("000aFF", "x").unwrap(),
            vec![0x00, 0x0a, 0xff]
        );
        for bad in ["", "abc", "+f", "0g", " 0", "éé"] {
            let err = decode_hex_secret(bad, "SECRET_NAME")
                .unwrap_err()
                .to_string();
            assert!(err.contains("SECRET_NAME"), "{bad}: {err}");
            assert!(bad.is_empty() || !err.contains(bad), "value echoed: {err}");
        }
        let decoded = decode_hex_secret(&"ab".repeat(64), "x").unwrap();
        assert_eq!(
            decoded.capacity(),
            64,
            "buffer must not over-allocate or regrow"
        );
    }

    const KNOWN_WRAPPED_KEY: &str = "\
        d4299fe680fce995adf6100ca7700e80cb276981c8e6efd60229f2a058c487340f34e9a6725a76a9680e9188\
        eaf1d3ca6b8e5c6d948735936cd5957c640cf3a68888a3dc720ab35d234496c8e5898737c27672eb4fa51d0d\
        fcd8148f9bfaac58497772f01059628ec01761d35b36b0b833712a85261ed37c67a07876f6cff182ab1bb72e\
        c582701713a9a2b38b8becb62c9eec909959784f1781dcaa4fc414b969d0ddbcc89a5ab23bf57fcdd90716ac\
        413849e25e625cf092b168ce7589e4ca5435b4c2aa3f2368665d8d6ebb965078548af8c87cd1f2d62b62136d\
        1e19950dc4c2714168cb2f05b528237f552098e2ebb53aff0c9660461bca778be50d2f5677d2d2cfc51e98e6\
        afc09323697781b4e82a2cf40603ba89f9b3c2f7abdd21a51238a58168395f1de3c498394908f3aa7012bd55\
        80edc50b3a1006d73b2f3dddb99040a399409b325f78e2588cee3cc07acbe80219c209503283f2170e9178ae\
        6a44f03ca990ddb768a610ea6736661425982f9887b8d51025c698b1ef8300c9e298fcac12a06a3fd03a4ef1\
        871eddcdcc2aadfb9cd0ef467c1c97dcd9f6615d62ad3aea08b8dc60089df1c11d7ff02842a2cdbeafd007b9\
        d57107a01ce2449801f085de6d6692fa9bf3d25194cb1ada6443419385942eb0c6d05ab8b462104811cb2db1\
        0756239d0dee656cb92bc2874939d1278b76cf296ee46cee2ef63a22c6ad2118716fa3c0f02646d15abda3b5\
        db62387ed47027fa32fb444046209c7a78a9e00e980f73cb7670173b8d435c812c8fb1aef8e2efe770929ddb\
        87c042ee46ce01995365495fd1148b88aa5b2220059db8dbeb06b85ed9501a9517f956bd6f3c08dc9e218d66\
        dd11f96148567a853179a0b5096738613b635d44b15573e7b483d0791c9b0ce62b812e5824efd60bcb18d890\
        3b07a0d474970dae2463a00e9fe0bbf1e90d031c8ba236b1ad4242e258183a1c82a01d768bf56645075f92ca\
        71c06b107b7eb29bed1414843c362b967acae9d3f8e67e0057dd2dcb1df0c9e6f5233a42e83cbaabdb9e56a9\
        e5a925feb4fd505ccd5ec0584ec4b240178ab273270fcee306a0574861963733fcc59df9376c4c0305a389e9\
        1ddef61f8d86bc80f2563ee653dda3fe8863e455c98af48ccecf865cafec67a92527927ffb222607844e35ed\
        bc892d06b28e25eaaa8bfd5b51a1e9d6f960d72a09c68b6f85159889c9df58ae3d0094fe2c8d7d352bae9e6e\
        1a820162b68add796930c4b9ae9b7b5ba8d6342fcd80aee78df01ad1be7cbe5c688d702d5c75b718c8e7909c\
        e67dded8631e486783aa8cc291ca982ef821141bb8979d0b4bf30ad8a44b7bb840f26fa4094d002eb4a61bc7\
        b2623c822d7b69244f974b27bdd158c7f583c89010398eb5d52ff5238d60d01deabaead5d475f01eb751803b\
        ac0982727a0b4d0556c8e41c0f79b30b170ce89d7ed77a990966cc1f6c235e09ca6f3e49289afb9fcda79df8\
        4346a0d034853978e52d88b96da564091ee0e2f9f33d0571f712717c58e2cfa64165216493620adc0a8ee48a\
        0e2c622acfa7a09a3ee8fb261a97e31af9031ec5daba4daddd5180b5d088285c3ea85b7acf69147d58217566\
        b22aeb993f03b7b2ed37071db19eec035ab8e95a5091b327337b3b6cc358765d62447c4b50e51fe0307d442f\
        eddc9a356029e2fa6b065eda8b83b6a496ea69756ddc0fe93b9f3249921c331ebee0518cba2a41fc8e9dc3a3\
        a3266bf9180b52b5cc6a5f2eed583dbbd33e3baa6ac574051f787f591adec88e05d12fb5cb40c5e11820ec47\
        a0828115b95f85a08f0ff437188e23af30c043953f9dafe67ec7627cf14d6fbb29202cdc0520789d6ede3022\
        38281e66bc27b5e1ffaac8d3cdc3ab0bd3dc71b198d64f008d642b931ce6e7050a07b3bbfd462c051cef1104\
        ffe8e0051ef28e662ba63a2490cbd099eb42806d1fa4ae1d911a94da55b128455a970f059df05bd3c8933fc2\
        1ced89e039e367abfb284a96e0a83d1bcfafa53655dc81b57b29d8f5a4c894a15de27d7679cb2327c8a2d092\
        965681013d0b70527212dcffc9ef18b65b54c0e89b9627c94e4fa67ce1b0d5aa564bb2bf8865f481bfc1e2b6\
        e870dac467b1c1bf9954059a87bb4b336c166f767692657d3c5ee7a058c8a40974af4644116583e447ae48d6\
        195e3394b905eebaeedac6a807a8666fc129378030e3bede9c731696410a3c978924b9e6783599390741586f\
        022d3734705e35e0c6b12847ecc7bc6e252cf7c7c8fcebaef8b7b68403abcd49";
}
