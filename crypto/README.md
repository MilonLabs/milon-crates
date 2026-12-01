# milon_crypto

Core cryptographic primitives for [Milon](https://www.milonlabs.com).

## Features

- **Multi-algorithm keys & signatures**:
  - **Ed25519** (32-byte public key, 64-byte signature, strict batch verification)
  - **secp256k1** (33-byte compressed public key, 65-byte Ethereum-compatible recoverable ECDSA signature)
  - **BLS12-381 (`min_pk`)** (48-byte public key, 96-byte signature, proof-of-possession & aggregation in `bls_agg`)
  - **FN-DSA-512** (post-quantum Falcon-512: 897-byte verification key, 1281-byte signing key, 666-byte signature, cached signer/verifier)
- **Addresses (`Address`)**: 20-byte account and app seed addresses with reserved-range exclusion and deterministic retry.
- **Domain-separated hashing**: BLAKE3-based `hash32`, `hash64`, and validator key derivation (`validator_derive`).
- **Dual Serde encoding**: Compact binary encoding for binary formats (e.g., `postcard`) and Base58 / relaxed hex encoding for human-readable formats (e.g., JSON).
- **Memory hygiene**: Secret key material implements `Zeroize` / `ZeroizeOnDrop`.

## Usage

```rust
use milon_crypto::{Address, secretkey::SecretKey};

let sk = SecretKey::new_fn_dsa512();
let pk = sk.fn_dsa512_public()?;
let address = Address::from_public_key(&pk);

let msg = b"milon-crypto";
let sig = sk.sign_fn_dsa512(msg)?;
sig.verify(msg, &pk)?;
assert!(!address.is_app_reserved());
# Ok::<(), milon_crypto::error::Error>(())
```

## Benchmarks

```bash
cargo bench -p milon_crypto --bench fn_dsa512
```

## License

Licensed under the [Apache License, Version 2.0](https://github.com/MilonLabs/milon-crates/blob/main/LICENSE).
