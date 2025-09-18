# airgap-seed

A secure, reproducible toolchain and library for generating BIP-39 mnemonics and Ethereum keys, showing them once, and leaving no traces. Designed for trust: no files, no logs, no clipboard, and verifiable builds.

## Contents
- Goals and threat model
- Design highlights
- Project layout
- Build and verify
- Using the TUI app (no-trace display)
- Library (Rust) usage
- FFI usage (C, Python, Go, Node N-API)
- Reproducible builds and binary verification
- Security rationale and constraints

---

## Goals and threat model

Goals:
- Generate high-quality entropy, BIP-39 mnemonics (12/24), and Ethereum private keys/addresses.
- Display secrets once in a secure terminal UI and erase them after exit.
- Ensure no disk writes, no logs, no clipboard use, and minimal memory lifetime.
- Give users a way to verify the binary/source integrity (self-hash + reproducible builds).
- Provide an embeddable Rust crate plus portable FFI for other languages.

Assumptions:
- You run this on a clean, offline machine during generation.
- You accept residual risks outside the app itself (malware, screen capture, etc.).

Non-goals:
- Guarding against a compromised OS or firmware.
- Providing a network service or cloud storage (intentionally avoided).

---

## Design highlights

- Cryptography:
  - BIP-39 mnemonics (bip39 v2), BIP-32 derivation (bip32), secp256k1 (k256), EIP-55 checksummed addresses.
  - Entropy from OS CSPRNG (OsRng).
- Memory hygiene:
  - Secrets stored in zeroize::Zeroizing / secrecy::SecretVec and cleared on drop.
  - Best-effort mlock/munlock to reduce swap exposure.
  - Core dumps disabled; panic set to abort.
- Terminal safety:
  - Alternate screen buffer; raw mode; scrollback purge (CSI 3 J) on exit.
  - Refuse under tmux/screen/SSH/non-TTY unless --force.
  - Ephemeral reveal (time-limited) and screen wipe on exit.
- Integrity and reproducibility:
  - --self-hash and --verify <sha256> on the app binary.
  - The library embeds a build-time source hash (AIRGAP_SEED_SOURCE_HASH) for dependent apps to verify.
  - Pinned toolchain; deterministic builds via Docker, locked dependencies.
- Extensibility:
  - Clean airgap_seed Rust API.
  - FFI for C, Python, Go, and Node (N-API via napi-rs).

---

## Project layout

- core/ — airgap-seed library with keygen/derivation and identity.
- app/ — airgap-seed TUI app (no-trace display; offline usage recommended).
- node_binding/ — Node N-API addon (napi-rs), produces node_binding.node.
- ffi/ — FFI demos by language:
  - ffi/c — C header and minimal demo.
  - ffi/python — Python ctypes demo.
  - ffi/go — Go cgo demo.
  - ffi/node — Node demo using the napi-rs addon.
- Dockerfile, Makefile, rust-toolchain.toml — reproducible build tooling.

---

## Build and verify

Rust toolchain:
```bash
# Build everything in release mode
make build

# Get binary hash and print it
make hash

# Binary self-hash (from app itself)
./target/release/airgap-seed --self-hash

# Verify the running binary matches a known hash (exit 0 on match)
./target/release/airgap-seed --verify <EXPECTED_SHA256>
```

Reproducible build via Docker:
```bash
make docker-build
# Then compute sha256 of /app/pksec inside the container or after copying out
```

One-shot FFI verification (Node, Python, Go, C):
```bash
make ffi-all
```

---

## Using the TUI app (no-trace display)

```bash
./target/release/airgap-seed    # run offline in a plain TTY (not tmux/screen)
# Space toggles reveal/hide (30s timeout); 'n' creates new seed; 'q' quits.
# Screen and scrollback are purged on exit; memory buffers are zeroized.
```

Flags:
- --self-hash — print SHA-256 of the running binary
- --verify <SHA256> — exit 0 if self-hash equals provided value
- --force — run even in risky environments (tmux/screen/SSH/non-TTY)

---

## Library (Rust) usage

Add dependency (path or published version):
```toml
airgap-seed = { path = "core" }
```

Basic usage:
```rust
use airgap_seed::{AirgapSeedIdentity, generate_mnemonic_and_seed, derive_eth_key_from_mnemonic};

fn ensure_integrity_or_exit(expected_source_hash: &str) {
    let id = AirgapSeedIdentity::current();
    assert!(id.matches_source_hash(expected_source_hash), "airgap-seed source hash mismatch");
}

fn main() {
    let expected = airgap_seed::AIRGAP_SEED_SOURCE_HASH; // allowlist expected hash
    ensure_integrity_or_exit(expected);

    let (mnemonic, _seed) = generate_mnemonic_and_seed(12, None).unwrap();
    let (_sk, addr) = derive_eth_key_from_mnemonic(&mnemonic, None, "m/44'/60'/0'/0/0").unwrap();
    println!("address={}", addr);
}
```

---

## FFI usage

C (header and buffer-based API, no heap management required for outputs):
```c
// ffi/c/seed_core.h
int airgap_seed_generate_mnemonic_into(int words, char* out_buf, size_t out_len);
int airgap_seed_derive_eth_address_into(const char* mnemonic, char* out_buf, size_t out_len);
```
Build demo:
```bash
make -C ffi/c demo
```

Python (ctypes):
```bash
python3 ffi/python/demo.py
```

Go (cgo):
```bash
cd ffi/go
DYLD_LIBRARY_PATH=../../target/release go run .
```

Node (N-API via napi-rs):
```bash
# Build the addon
cd node_binding && npm install && npm run build
# Run demo
node ffi/node/index.js
```

---

## Reproducible builds and binary verification

- The repo pins the Rust toolchain (rust-toolchain.toml) and locks dependencies.
- Deterministic release settings: panic = "abort", LTO, single codegen-unit, stripped.
- The app exposes --self-hash and --verify to let users check integrity.
- The library embeds AIRGAP_SEED_SOURCE_HASH (hash over core/Cargo.toml + core/src/**) so embedders can refuse to run if the library’s embedded source hash doesn’t match their allowlist.

Suggested workflow for releases:
- Publish source tag with Cargo.lock and Dockerfile.
- Build deterministically in CI and locally; publish SHA-256 checksums and signatures.
- Encourage independent rebuilders to attest matching hashes.

---

## Security rationale and constraints

- No traces:
  - No file writes, no logs, no clipboard, no analytics.
  - Terminal runs in alternate screen; on exit, the app clears screen + scrollback.
- Memory hygiene:
  - Secrets stored in Zeroizing / SecretVec and dropped ASAP.
  - Best-effort mlock/munlock to prevent swapping; disable core dumps.
- Environment hardening:
  - Refuse to run in tmux/screen/SSH/non-TTY by default; --force to override.
  - Set restrictive umask; on Linux, prctl to disable dumpable and no_new_privs.
- Deterministic behavior & auditability:
  - Pinned toolchain; reproducible builds; app and library hash verification.

Limitations and guidance:
- A compromised OS, kernel, or terminal can still exfiltrate secrets. Run on a clean, offline machine.
- Consider using a Linux VT (Ctrl+Alt+F3) or equivalent environment without emulator scrollback.
- Reboot after use if extremely cautious; consider RAM disk execution.

---

## License

Choose a license appropriate for your project (e.g., Apache-2.0 or MIT). Add it to LICENSE.

---

## Acknowledgements

- RustCrypto (bip39, bip32, k256, sha3)
- secrecy, zeroize, ratatui, crossterm
- napi-rs team for the Node N-API toolchain
