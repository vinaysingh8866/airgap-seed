use anyhow::{anyhow, Result};
use bip39::{Language, Mnemonic};
use secrecy::{SecretVec, ExposeSecret};
use zeroize::Zeroizing;
use rand::rngs::OsRng;
use rand::RngCore;
use bip32::{DerivationPath, XPrv};
use k256::{SecretKey, ecdsa::SigningKey};
use sha3::{Digest, Keccak256};
use hex::ToHex;
use std::ffi::{CString, CStr};
use std::os::raw::{c_char, c_int};
use libc::size_t;
use std::ptr;

/// Build-time source hash of this crate (Cargo.toml + src/**). Dependents can check this to
/// ensure they are linking the expected, unmodified code.
pub const AIRGAP_SEED_SOURCE_HASH: &str = env!("AIRGAP_SEED_SOURCE_HASH");

/// Public identity for this crate so embedders can verify provenance at runtime.
#[derive(Debug, Clone)]
pub struct AirgapSeedIdentity {
    pub crate_name: &'static str,
    pub crate_version: &'static str,
    pub source_hash: &'static str,
}

impl AirgapSeedIdentity {
    pub fn current() -> Self {
        Self {
            crate_name: env!("CARGO_PKG_NAME"),
            crate_version: env!("CARGO_PKG_VERSION"),
            source_hash: AIRGAP_SEED_SOURCE_HASH,
        }
    }

    /// Return true if the embedded source hash matches the expected one
    pub fn matches_source_hash(&self, expected_hex: &str) -> bool {
        self.source_hash.eq_ignore_ascii_case(expected_hex)
    }
}

/// Create a new BIP-39 mnemonic (English wordlist).
///
/// - Supports 12 or 24 words (128-bit or 256-bit entropy)
/// - Entropy comes from the OS CSPRNG
/// - The returned string is wrapped in `Zeroizing` so its memory is wiped on drop
pub fn generate_mnemonic(word_count: usize) -> Result<Zeroizing<String>> {
    let entropy_len = match word_count {
        12 => 16, // 128-bit entropy
        24 => 32, // 256-bit entropy
        _ => return Err(anyhow!("unsupported word count: {word_count} (use 12 or 24)")),
    };
    let mut entropy = vec![0u8; entropy_len];
    OsRng.fill_bytes(&mut entropy);
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)?;
    Ok(Zeroizing::new(mnemonic.to_string()))
}

/// Turn a mnemonic into its BIP-39 seed.
///
/// - `passphrase` is optional (the standard "mnemonic" salt)
/// - Returns the seed bytes wrapped in `SecretVec` so they aren't accidentally logged or copied
/// - Memory is cleared on drop
pub fn mnemonic_to_seed(mnemonic_phrase: &str, passphrase: Option<&str>) -> Result<SecretVec<u8>> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, mnemonic_phrase)?;
    let seed = mnemonic.to_seed_normalized(passphrase.unwrap_or(""));
    Ok(SecretVec::new(seed.to_vec()))
}

/// Derive an Ethereum keypair and address from a mnemonic.
///
/// - Uses BIP-32 over secp256k1 to derive a child private key
/// - Default path if empty: m/44'/60'/0'/0/0
/// - Computes the EIP-55 checksummed address from the uncompressed public key
pub fn derive_eth_key_from_mnemonic(
    mnemonic_phrase: &str,
    passphrase: Option<&str>,
    derivation_path: &str,
) -> Result<(SecretVec<u8>, String)> {
    let seed = mnemonic_to_seed(mnemonic_phrase, passphrase)?;
    // Parse derivation path (or fall back to the standard ETH path)
    let path_str = if derivation_path.is_empty() { "m/44'/60'/0'/0/0" } else { derivation_path };
    let path: DerivationPath = path_str.parse()?;
    let child_xprv = XPrv::derive_from_path(seed.expose_secret(), &path)?;
    // Export raw secp256k1 secret key bytes (kept in a secrecy container)
    let sk_bytes = child_xprv.to_bytes();
    let secret = SecretVec::new(sk_bytes.to_vec());

    // Compute Ethereum address (EIP-55 checksum)
    let secret_key = SecretKey::from_bytes((&sk_bytes).into()).map_err(|e| anyhow!("k256 secret key: {e}"))?;
    let signing_key = SigningKey::from(secret_key);
    let verifying_key = signing_key.verifying_key();
    let uncompressed = verifying_key.to_encoded_point(false);
    let pubkey_bytes = &uncompressed.as_bytes()[1..]; // skip 0x04
    let mut hasher = Keccak256::new();
    hasher.update(pubkey_bytes);
    let hash = hasher.finalize();
    let addr_bytes = &hash[12..];
    let addr_hex = addr_to_eip55(addr_bytes);

    Ok((secret, addr_hex))
}

/// Convenience: generate a mnemonic and its seed together.
///
/// Useful for flows that need both values immediately.
pub fn generate_mnemonic_and_seed(word_count: usize, passphrase: Option<&str>) -> Result<(Zeroizing<String>, SecretVec<u8>)> {
    let mnemonic = generate_mnemonic(word_count)?;
    let seed = mnemonic_to_seed(&mnemonic, passphrase)?;
    Ok((mnemonic, seed))
}

/// Convert a 20-byte address into its EIP-55 checksummed hex form.
fn addr_to_eip55(addr: &[u8]) -> String {
    let hex_lower = addr.encode_hex::<String>();
    let mut hasher = Keccak256::new();
    hasher.update(hex_lower.as_bytes());
    let digest = hasher.finalize();

    let mut out = String::with_capacity(42);
    out.push('0');
    out.push('x');
    for (i, ch) in hex_lower.chars().enumerate() {
        let nibble = (digest[i / 2] >> (4 * (1 - (i % 2)))) & 0xF;
        if ch.is_ascii_hexdigit() && ch.is_ascii_alphabetic() {
            if nibble >= 8 { out.push(ch.to_ascii_uppercase()); } else { out.push(ch); }
        } else {
            out.push(ch);
        }
    }
    out
}

// =========================
// FFI (C ABI) EXPERIMENTAL
// =========================
// Minimal exports with heap-allocated C strings and explicit free.
// Secrets are only returned if the caller requests them; callers must handle display/zeroization responsibly.

#[no_mangle]
pub extern "C" fn airgap_seed_identity_source_hash() -> *mut c_char {
    let s = AIRGAP_SEED_SOURCE_HASH.to_string();
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn airgap_seed_identity_version() -> *mut c_char {
    let s = env!("CARGO_PKG_VERSION").to_string();
    match CString::new(s) { Ok(c) => c.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[no_mangle]
pub extern "C" fn airgap_seed_identity_name() -> *mut c_char {
    let s = env!("CARGO_PKG_NAME").to_string();
    match CString::new(s) { Ok(c) => c.into_raw(), Err(_) => std::ptr::null_mut() }
}

#[no_mangle]
pub extern "C" fn airgap_seed_generate_mnemonic(words: c_int) -> *mut c_char {
    let wc = if words == 24 { 24 } else { 12 };
    match generate_mnemonic(wc) {
        Ok(m) => match CString::new(m.to_string()) { Ok(c) => c.into_raw(), Err(_) => std::ptr::null_mut() },
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn airgap_seed_derive_eth_address(mnemonic: *const c_char) -> *mut c_char {
    if mnemonic.is_null() { return std::ptr::null_mut(); }
    let cstr = unsafe { CStr::from_ptr(mnemonic) };
    let phrase = match cstr.to_str() { Ok(s) => s, Err(_) => return std::ptr::null_mut() };
    match derive_eth_key_from_mnemonic(phrase, None, "m/44'/60'/0'/0/0") {
        Ok((_sk, addr)) => match CString::new(addr) { Ok(c) => c.into_raw(), Err(_) => std::ptr::null_mut() },
        Err(_) => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn airgap_seed_free_string(ptr: *mut c_char) {
    if ptr.is_null() { return; }
    unsafe { let _ = CString::from_raw(ptr); }
}

// Buffer-oriented, no-allocation APIs (preferred)

#[no_mangle]
pub extern "C" fn airgap_seed_generate_mnemonic_into(words: c_int, out_buf: *mut c_char, out_len: size_t) -> c_int {
    if out_buf.is_null() { return 0; }
    let wc = if words == 24 { 24 } else { 12 };
    match generate_mnemonic(wc) {
        Ok(m) => {
            let s = m.as_str();
            let needed = s.len() + 1; // include NUL
            if (out_len as usize) < needed {
                return -(needed as c_int);
            }
            unsafe {
                ptr::copy_nonoverlapping(s.as_ptr() as *const c_char, out_buf, s.len());
                *out_buf.add(s.len()) = 0;
            }
            s.len() as c_int
        }
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn airgap_seed_derive_eth_address_into(mnemonic: *const c_char, out_buf: *mut c_char, out_len: size_t) -> c_int {
    if mnemonic.is_null() || out_buf.is_null() { return 0; }
    let cstr = unsafe { CStr::from_ptr(mnemonic) };
    let phrase = match cstr.to_str() { Ok(s) => s, Err(_) => return 0 };
    match derive_eth_key_from_mnemonic(phrase, None, "m/44'/60'/0'/0/0") {
        Ok((_sk, addr)) => {
            let needed = addr.len() + 1;
            if (out_len as usize) < needed { return -(needed as c_int); }
            unsafe {
                ptr::copy_nonoverlapping(addr.as_ptr() as *const c_char, out_buf, addr.len());
                *out_buf.add(addr.len()) = 0;
            }
            addr.len() as c_int
        }
        Err(_) => 0,
    }
}


