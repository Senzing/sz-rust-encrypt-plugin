//! Key tool for the post-quantum encryption plugin.
//!
//! ```text
//! sz_pq_keytool keygen              # new ML-KEM-768 key pair
//! sz_pq_keytool wrap <ENCAP_KEY>    # wrap a new random data key to that public key
//! ```
//!
//! `wrap` uses `SZ_PQ_DATA_KEY` (64 hex chars) instead of a random data key
//! when it is set, e.g. to re-wrap an existing data key to a new key pair.

use std::process::ExitCode;
use sz_common::parse_hex_string;
use sz_pq_encrypt_plugin::key_wrap::{
    DATA_KEY_LEN, generate_data_key, generate_keypair, to_hex, wrap_data_key,
};
use sz_pq_encrypt_plugin::{ENV_DECAP_KEY, ENV_WRAPPED_KEY};
use zeroize::Zeroizing;

const ENV_DATA_KEY: &str = "SZ_PQ_DATA_KEY";

fn usage() -> ExitCode {
    eprintln!("usage: sz_pq_keytool keygen");
    eprintln!("       sz_pq_keytool wrap <ENCAP_KEY_HEX>   (optional {ENV_DATA_KEY} env)");
    ExitCode::from(2)
}

fn keygen() -> Result<(), String> {
    let (seed, ek) = generate_keypair().map_err(|e| e.to_string())?;
    println!("# Private: give only to the Senzing process that loads the plugin.");
    println!("{ENV_DECAP_KEY}={}", Zeroizing::new(to_hex(&seed)).as_str());
    println!("# Public: use with `sz_pq_keytool wrap`.");
    println!("SZ_PQ_ENCAP_KEY={}", to_hex(&ek));
    Ok(())
}

fn data_key() -> Result<Zeroizing<[u8; DATA_KEY_LEN]>, String> {
    let Ok(hex) = std::env::var(ENV_DATA_KEY).map(Zeroizing::new) else {
        return Ok(generate_data_key());
    };
    let bytes = Zeroizing::new(parse_hex_string(&hex, ENV_DATA_KEY).map_err(|e| e.to_string())?);
    let mut key = Zeroizing::new([0u8; DATA_KEY_LEN]);
    if bytes.len() != DATA_KEY_LEN {
        return Err(format!(
            "{ENV_DATA_KEY} must be {} hex characters",
            DATA_KEY_LEN * 2
        ));
    }
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn wrap(encap_hex: &str) -> Result<(), String> {
    let ek = parse_hex_string(encap_hex, "ENCAP_KEY").map_err(|e| e.to_string())?;
    let key = data_key()?;
    let wrapped = wrap_data_key(&ek, &key).map_err(|e| e.to_string())?;
    println!("{ENV_WRAPPED_KEY}={}", to_hex(&wrapped));
    Ok(())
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
