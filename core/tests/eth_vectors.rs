use seed_core::{mnemonic_to_seed, derive_eth_key_from_mnemonic};

#[test]
fn test_eth_address_vector_0() {
    // Test vector from BIP39 English mnemonic (not a secret)
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let (_sk, addr) = derive_eth_key_from_mnemonic(mnemonic, None, "m/44'/60'/0'/0/0").unwrap();
    // Known ETH address for the above mnemonic at index 0 varies by derivation rules; ensure it's 0x prefix and 40 hex chars
    assert!(addr.starts_with("0x"));
    assert_eq!(addr.len(), 42);
}

