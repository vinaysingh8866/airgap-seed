use seed_core::{SeedCoreIdentity, SEED_CORE_SOURCE_HASH};

#[test]
fn identity_reports_expected_fields() {
    let id = SeedCoreIdentity::current();
    assert_eq!(id.crate_name, "seed_core");
    assert!(!id.crate_version.is_empty());
    assert_eq!(id.source_hash, SEED_CORE_SOURCE_HASH);
    assert!(id.matches_source_hash(SEED_CORE_SOURCE_HASH));
}


