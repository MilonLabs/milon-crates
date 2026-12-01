//! Wallet errors and the wallet-specific [`Result`] alias.

use thiserror::Error;

/// Errors from mnemonic generation, path parsing, and key derivation.
#[derive(Error, Debug)]
pub enum WalletError {
    /// The BIP39 phrase is malformed or its checksum is invalid.
    #[error("invalid mnemonic")]
    InvalidMnemonic,

    /// The operating system's entropy source is unavailable.
    #[error("wallet entropy source unavailable")]
    EntropyUnavailable(#[source] rand::rngs::SysError),

    /// The BIP32 or SLIP-0010 path is invalid or an index is out of range.
    #[error("invalid derivation path: {0}")]
    InvalidDerivationPath(String),

    /// An error propagated from [`milon_crypto`].
    #[error(transparent)]
    Crypto(#[from] milon_crypto::error::Error),
}

/// A [`std::result::Result`] with [`WalletError`] as its error type.
pub type Result<T> = std::result::Result<T, WalletError>;

impl From<bip39::Error> for WalletError {
    fn from(_: bip39::Error) -> Self {
        Self::InvalidMnemonic
    }
}

impl From<near_slip10::Error> for WalletError {
    fn from(e: near_slip10::Error) -> Self {
        Self::InvalidDerivationPath(e.to_string())
    }
}
