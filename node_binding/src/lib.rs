use napi::bindgen_prelude::*;
use napi_derive::napi;
use airgap_seed::{AirgapSeedIdentity, generate_mnemonic_and_seed, derive_eth_key_from_mnemonic};

#[napi(object)]
pub struct Identity {
  pub name: String,
  pub version: String,
  pub source_hash: String,
}

#[napi]
pub fn identity() -> Identity {
  let id = AirgapSeedIdentity::current();
  Identity { name: id.crate_name.to_string(), version: id.crate_version.to_string(), source_hash: id.source_hash.to_string() }
}

#[napi]
pub fn generate_address(words: i32) -> Result<String> {
  let wc = if words == 24 { 24 } else { 12 };
  let (mnemonic, _seed) = generate_mnemonic_and_seed(wc as usize, None).map_err(|e| Error::new(Status::GenericFailure, format!("{}", e)))?;
  let (_sk, addr) = derive_eth_key_from_mnemonic(&mnemonic, None, "m/44'/60'/0'/0/0").map_err(|e| Error::new(Status::GenericFailure, format!("{}", e)))?;
  Ok(addr)
}


