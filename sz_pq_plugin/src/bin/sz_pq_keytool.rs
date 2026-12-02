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

use std::process::ExitCode;
use sz_common::parse_hex_string;
use sz_pq_encrypt_plugin::key_wrap::{
    DATA_KEY_LEN, generate_data_key, generate_keypair, to_hex, unwrap_data_key, wrap_data_key,
};
use sz_pq_encrypt_plugin::{ENV_DECAP_KEY, ENV_WRAPPED_KEY};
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
    println!("# Private: give only to the Senzing process that loads the plugin.");
    println!("{ENV_DECAP_KEY}={}", Zeroizing::new(to_hex(&seed)).as_str());
    println!("# Public: use with `sz_pq_keytool wrap` or `rewrap`.");
    println!("SZ_PQ_ENCAP_KEY={}", to_hex(&ek));
    Ok(())
}

fn env_hex(name: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let hex = std::env::var(name)
        .map(Zeroizing::new)
        .map_err(|e| format!("{name}: {e}"))?;
    parse_hex_string(&hex, name)
        .map(Zeroizing::new)
        .map_err(|e| e.to_string())
}

fn print_wrapped(encap_hex: &str, data_key: &[u8; DATA_KEY_LEN]) -> Result<(), String> {
    let ek = parse_hex_string(encap_hex, "ENCAP_KEY").map_err(|e| e.to_string())?;
    let wrapped = wrap_data_key(&ek, data_key).map_err(|e| e.to_string())?;
    println!("{ENV_WRAPPED_KEY}={}", to_hex(&wrapped));
    Ok(())
}

fn wrap(encap_hex: &str) -> Result<(), String> {
    eprintln!(
        "note: wrapping a NEW random data key. Wrap once and give every Senzing \
         process the same {ENV_WRAPPED_KEY}; use `rewrap` to rotate the key pair."
    );
    print_wrapped(encap_hex, &generate_data_key())
}

fn rewrap(new_encap_hex: &str) -> Result<(), String> {
    let seed = env_hex(ENV_DECAP_KEY)?;
    let wrapped = env_hex(ENV_WRAPPED_KEY)?;
    let data_key = unwrap_data_key(&seed, &wrapped).map_err(|e| e.to_string())?;
    print_wrapped(new_encap_hex, &data_key)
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
