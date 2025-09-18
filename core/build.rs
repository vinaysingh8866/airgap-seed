use sha2::{Digest, Sha256};
use std::{fs, path::Path};
use walkdir::WalkDir;

fn main() {
    // Compute a source hash over relevant files to embed for runtime verification by dependents
    let mut hasher = Sha256::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for entry in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        let path = entry.path();
        // Include Cargo.toml and src/**/*.rs for this crate
        let include = (path.ends_with("Cargo.toml") && path.parent() == Some(root))
            || (path.extension().map(|e| e == "rs").unwrap_or(false) && path.components().any(|c| c.as_os_str() == "src"));
        if include {
            if let Ok(bytes) = fs::read(path) {
                hasher.update(bytes);
            }
        }
    }
    let digest = hasher.finalize();
    let hex = hex::encode(digest);
    println!("cargo:rustc-env=AIRGAP_SEED_SOURCE_HASH={}", hex);
}


