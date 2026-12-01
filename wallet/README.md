# milon_wallet

BIP39 mnemonic management and deterministic HD key derivation for [Milon](https://www.milonlabs.com) wallets.

## Features

- **BIP39 mnemonics (`Mnemonic`)**: English word list generation (12/15/18/21/24 words, defaulting to 24 words) and PBKDF2 seed derivation.
- **Standard Milon derivation paths (`DerivationPath`)**:
  - Classical Ed25519 accounts: `m/44'/1111'/{account}'/0'` (SLIP-0010 hardened derivation)
  - Post-quantum FN-DSA-512 accounts: `m/44'/1111'/{account}'/1'` (HKDF-SHA256 deterministic keygen)
- **Convenient re-exports**: Exposes `Address`, `PublicKey`, `SecretKey`, `Signature` from `milon_crypto`, and `keyless` / `derive_keyless_address` from `milon_keyless`.

## Usage

```rust
use milon_wallet::{Address, Mnemonic, Wallet};

let mnemonic = Mnemonic::generate_default()?;
let pq_sk = Wallet::derive_fn_dsa512_default_account(&mnemonic, "", 0)?;
let pq_pk = pq_sk.fn_dsa512_public()?;
let pq_addr = Address::from_public_key(&pq_pk);

let classical_sk = Wallet::derive_classical_default_account(&mnemonic, "", 0)?;
let classical_addr = Address::from_public_key(&classical_sk.ed25519_public());

assert!(!pq_addr.is_app_reserved());
assert!(!classical_addr.is_app_reserved());
# Ok::<(), milon_wallet::WalletError>(())
```

## License

Licensed under the [Apache License, Version 2.0](https://github.com/MilonLabs/milon-crates/blob/main/LICENSE).
