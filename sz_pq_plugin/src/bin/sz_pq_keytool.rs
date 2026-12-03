//! Key tool for the post-quantum encryption plugin.
//!
//! ```text
//! sz_pq_keytool keygen                # new ML-KEM-1024 key pair
//! sz_pq_keytool wrap <ENCAP_KEY>      # wrap a NEW random data key to that public key
//! sz_pq_keytool rewrap <ENCAP_KEY>    # re-wrap the CURRENT data key to a new public key
//! ```
//!
//! `rewrap` reads the current `SZ_PQ_DECAP_KEY` and `SZ_PQ_WRAPPED_KEY` from
//! the environment, so existing data stays readable after a key-pair rotation.
//! `wrap` and `rewrap` print the plugin signature for the data key on stderr;
//! every Senzing process sharing a repository must show the same one.

use aes_gcm_siv::Aes256GcmSiv;
use aes_gcm_siv::aead::KeyInit;
use std::env::VarError;
use std::process::ExitCode;
use sz_pq_encrypt_plugin::key_wrap::{
    DataKey, decode_hex_secret, generate_data_key, generate_keypair, key_check_value,
    rewrap_data_key, to_hex, unwrap_data_key, wrap_data_key,
};
use sz_pq_encrypt_plugin::{ENV_DECAP_KEY, ENV_WRAPPED_KEY, SIGNATURE_PREFIX};
use zeroize::Zeroizing;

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
    eprintln!("note: {ENV_DECAP_KEY} is private; give it only to the Senzing processes.");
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
    let cipher = Aes256GcmSiv::new((&***data_key).into());
    let kcv = key_check_value(&cipher).map_err(|e| e.to_string())?;
    eprintln!("note: plugin signature for this data key: {SIGNATURE_PREFIX}{kcv}");
    Ok(())
}

fn wrap(encap_hex: &str) -> Result<(), String> {
    let ek = decode_hex_secret(encap_hex, "ENCAP_KEY").map_err(|e| e.to_string())?;
    let data_key = generate_data_key();
    let wrapped = wrap_data_key(&ek, &data_key).map_err(|e| e.to_string())?;
    println!("{ENV_WRAPPED_KEY}={}", to_hex(&wrapped));
    eprintln!(
        "note: wrapped a NEW random data key. Wrap once and give every Senzing \
         process the same {ENV_WRAPPED_KEY}; use `rewrap` to rotate the key pair."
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
