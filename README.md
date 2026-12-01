# milon-crates

[![CI](https://github.com/MilonLabs/milon-crates/actions/workflows/ci.yml/badge.svg)](https://github.com/MilonLabs/milon-crates/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.89.0-informational.svg)](Cargo.toml)

Shared Rust libraries for [Milon](https://www.milonlabs.com), providing core cryptographic primitives, MIP-29 Keyless identity derivation, and BIP39/HD wallet utilities.

## Crates

| Crate | Path | Description |
| --- | --- | --- |
| [`milon_crypto`](crates/crypto) | `crates/crypto` | Keys, signatures, on-chain addresses, domain-separated BLAKE3 hashing, BLS12-381 aggregation, and post-quantum FN-DSA-512 primitives |
| [`milon_keyless`](crates/keyless) | `crates/keyless` | Deterministic MIP-29 Keyless identity derivations (BN254 Poseidon address seed, audience hash, nonce commitment, and session ID) |
| [`milon_wallet`](crates/wallet) | `crates/wallet` | BIP39 mnemonics, SLIP-0010 Ed25519 HD derivation, and deterministic HKDF-based FN-DSA-512 key derivation |

### Dependency Architecture

```text
milon_crypto
  ├── milon_keyless
  └── milon_wallet ──► milon_keyless
```

## Quick Start

Add the crate(s) you need to your `Cargo.toml`:

```toml
[dependencies]
milon_crypto = { git = "https://github.com/MilonLabs/milon-crates", tag = "v0.1.0" }
milon_keyless = { git = "https://github.com/MilonLabs/milon-crates", tag = "v0.1.0" }
milon_wallet = { git = "https://github.com/MilonLabs/milon-crates", tag = "v0.1.0" }
```

### Derive a Post-Quantum Wallet Account

```rust
use milon_wallet::{Address, Mnemonic, Wallet};

fn main() -> milon_wallet::Result<()> {
    let mnemonic = Mnemonic::generate_default()?;
    let sk = Wallet::derive_fn_dsa512_default_account(&mnemonic, "", 0)?;
    let pk = sk.fn_dsa512_public()?;
    let address = Address::from_public_key(&pk);

    let sig = sk.sign_fn_dsa512(b"hello milon")?;
    sig.verify(b"hello milon", &pk)?;
    assert!(!address.is_app_reserved());
    Ok(())
}
```

### Derive a Keyless Account Address

```rust
use milon_keyless::derive_keyless_address;

let provider_id = [1u8; 32];
let address = derive_keyless_address(&provider_id, "client-a", "alice");
assert!(!address.is_app_reserved());
```

## Requirements

- **Rust Edition:** 2024
- **MSRV (Minimum Supported Rust Version):** `1.89.0` (stable)

## Development

```bash
# Run all unit, integration, and doc tests
cargo test --workspace

# Check formatting
cargo fmt --all -- --check

# Run Clippy across all targets
cargo clippy --workspace --all-targets -- -D warnings

# Build API documentation
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# Run FN-DSA-512 benchmarks
cargo bench -p milon_crypto --bench fn_dsa512
```

## Security

This repository contains cryptographic and key-management code. If you discover a security vulnerability, please follow the responsible disclosure process described in [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting a pull request.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
