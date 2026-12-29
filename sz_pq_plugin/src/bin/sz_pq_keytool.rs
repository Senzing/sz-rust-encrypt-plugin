//! Key tool for the post-quantum encryption plugin.
//!
//! ```text
//! sz_pq_keytool keygen                # new ML-KEM-1024 key pair
//! sz_pq_keytool wrap <ENCAP_KEY>      # wrap a NEW random data key to that public key
//! sz_pq_keytool rewrap <ENCAP_KEY>    # re-wrap the CURRENT data key to a new public key
//! ```
//!
//! `rewrap` reads the current `SZ_PQ_DECAP_KEY` and `SZ_PQ_WRAPPED_KEY` from
//! this tool's environment, so existing data stays readable after a key-pair
//! rotation. `wrap` and `rewrap` print, on stderr, the signature of a repository
//! whose hash key is that data key. The plugin itself reads no environment: its
//! keys are settings (README).

use std::env::VarError;
use std::process::ExitCode;
use sz_common::decode_hex_secret;
use sz_common::session_cipher::signature_of;
use sz_pq_encrypt_plugin::SIGNATURE_PREFIX;
use sz_pq_encrypt_plugin::key_wrap::{
    DataKey, generate_data_key, generate_keypair, rewrap_data_key, to_hex, unwrap_data_key,
    wrap_data_key,
};
use zeroize::Zeroizing;

/// The decapsulation key seed: the setting `ENCRYPTION_KEY`.
const ENV_DECAP_KEY: &str = "SZ_PQ_DECAP_KEY";
/// A wrapped key: the setting `ENCRYPTION_WRAPPED_KEY` or `ENCRYPTION_HASH_KEY`.
const ENV_WRAPPED_KEY: &str = "SZ_PQ_WRAPPED_KEY";

fn usage() -> ExitCode {
    eprintln!("usage: sz_pq_keytool keygen");
    eprintln!("       sz_pq_keytool wrap <ENCAP_KEY_HEX>");
    eprintln!(
        "       sz_pq_keytool rewrap <NEW_ENCAP_KEY_HEX>   (needs current {ENV_DECAP_KEY}, {ENV_WRAPPED_KEY})"
    );
    ExitCode::from(2)
}

fn keygen() -> Result<(), String> {
    let (seed, ek) = generate_keypair().map_err(|e| e.to_string())?;
    println!("{ENV_DECAP_KEY}={}", Zeroizing::new(to_hex(&seed)).as_str());
    println!("SZ_PQ_ENCAP_KEY={}", to_hex(&ek));
    eprintln!("note: {ENV_DECAP_KEY} is private: it is the setting ENCRYPTION_KEY.");
    Ok(())
}

/// Read and decode a hex key from the environment; errors never echo the value.
fn env_hex(name: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let hex = std::env::var(name)
        .map(Zeroizing::new)
        .map_err(|e| match e {
            VarError::NotPresent => format!("{name} is not set"),
            VarError::NotUnicode(_) => format!("{name} is not valid UTF-8"),
        })?;
    decode_hex_secret(&hex, name).map_err(|e| e.to_string())
}

fn print_signature(data_key: &DataKey) -> Result<(), String> {
    let signature = signature_of(SIGNATURE_PREFIX, data_key).map_err(|e| e.to_string())?;
    eprintln!("note: signature of a repository with this hash key: {signature}");
    Ok(())
}

fn wrap(encap_hex: &str) -> Result<(), String> {
    let ek = decode_hex_secret(encap_hex, "ENCAP_KEY").map_err(|e| e.to_string())?;
    let data_key = generate_data_key();
    let wrapped = wrap_data_key(&ek, &data_key).map_err(|e| e.to_string())?;
    println!("{ENV_WRAPPED_KEY}={}", to_hex(&wrapped));
    eprintln!(
        "note: wrapped a NEW random data key. A repository needs two, for \
         ENCRYPTION_WRAPPED_KEY and ENCRYPTION_HASH_KEY; every session on it must \
         use the same ones. Use `rewrap` to rotate the key pair."
    );
    print_signature(&data_key)
}

fn rewrap(new_encap_hex: &str) -> Result<(), String> {
    let seed = env_hex(ENV_DECAP_KEY)?;
    let wrapped = env_hex(ENV_WRAPPED_KEY)?;
    let ek = decode_hex_secret(new_encap_hex, "NEW_ENCAP_KEY").map_err(|e| e.to_string())?;
    let new_wrapped = rewrap_data_key(&seed, &wrapped, &ek).map_err(|e| e.to_string())?;
    println!("{ENV_WRAPPED_KEY}={}", to_hex(&new_wrapped));
    let data_key = unwrap_data_key(&seed, &wrapped).map_err(|e| e.to_string())?;
    print_signature(&data_key)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["keygen"] => keygen(),
        ["wrap", encap_hex] => wrap(encap_hex),
        ["rewrap", encap_hex] => rewrap(encap_hex),
        _ => return usage(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
