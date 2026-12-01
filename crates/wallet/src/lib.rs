//! BIP39 mnemonics and HD key derivation for Milon wallets, using key and address types from [`milon_crypto`].
//! The [`keyless`] module exposes the shared Keyless protocol derivations.
//!
//! Wallet applications use this crate. The node and executor use the underlying cryptographic types directly.
//!
//! # Example
//!
//! ```
//! use milon_wallet::{Address, Mnemonic, Wallet};
//!
//! let mnemonic = Mnemonic::generate_default()?;
//! let sk = Wallet::derive_fn_dsa512_default_account(&mnemonic, "", 0)?;
//! let addr = Address::from_public_key(&sk.fn_dsa512_public()?);
//! assert!(!addr.is_app_reserved());
//! # Ok::<(), milon_wallet::WalletError>(())
//! ```

pub mod derive;
pub mod error;
pub mod fn_dsa_derive;
pub mod hd;
pub mod mnemonic;

pub use derive::{Wallet, derive_classical_sk, derive_fn_dsa512_sk};
pub use error::{Result, WalletError};
pub use hd::{DerivationPath, MILON_CLASSICAL_SUBPATH, MILON_COIN_TYPE, MILON_PQ_SUBPATH};
/// Signature type re-exported for wallet clients.
pub use milon_crypto::signature::Signature;
pub use milon_crypto::{Address, PublicKey, secretkey::SecretKey};
pub use milon_keyless::{self as keyless, derive_keyless_address};
pub use mnemonic::{Mnemonic, WordCount};
