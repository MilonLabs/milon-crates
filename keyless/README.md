# milon_keyless

Deterministic Keyless identity derivation primitives (MIP-29) for [Milon](https://www.milonlabs.com).

## Overview

`milon_keyless` provides pure, I/O-free protocol derivations shared between on-chain verification logic, provers, and client wallets:

- `derive_address_seed` — BN254 circomlib-compatible Poseidon hash over `(provider_id, audience, sub)`
- `address_from_seed` / `derive_keyless_address` — derives the non-reserved 20-byte Milon `Address`
- `audience_hash` — fixed-capacity BN254 Poseidon hash of an OIDC audience
- `ephemeral_commitment` — BN254 Poseidon nonce commitment binding `(provider_id, audience_hash, ephemeral_pk, expiry_ms)` across all `milon_crypto::PublicKey` variants
- `derive_session_id` — domain-separated BLAKE3 session identifier

## Usage

```rust
use milon_crypto::PublicKey;
use milon_keyless::{
    audience_hash, derive_address_seed, derive_keyless_address, derive_session_id,
    ephemeral_commitment,
};

let provider_id = [1u8; 32];
let seed = derive_address_seed(&provider_id, "client-a", "alice");
let address = derive_keyless_address(&provider_id, "client-a", "alice");
let aud_hash = audience_hash("client-a");

let ephemeral_pk = PublicKey::ED25519([7u8; 32]);
let session_id = derive_session_id(&provider_id, &seed, &ephemeral_pk);
let commitment = ephemeral_commitment(&provider_id, &aud_hash, &ephemeral_pk, 1_000_000);
assert!(!address.is_app_reserved());
assert_ne!(session_id, commitment);
```

## License

Licensed under the [Apache License, Version 2.0](https://github.com/MilonLabs/milon-crates/blob/main/LICENSE).
