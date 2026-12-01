//! The crate-wide [`enum@Error`] type and [`Result`] alias.

use thiserror::Error;

/// Errors returned by cryptographic operations and encoding routines.
#[derive(Error, Debug)]
pub enum Error {
    /// Fixed-size Base58 decoding with `five8` failed.
    #[error(transparent)]
    Five8Base58Decode(#[from] five8::DecodeError),

    /// Hex encoding or decoding with [`faster_hex`] failed.
    #[error(transparent)]
    FromHex(#[from] faster_hex::Error),

    /// An Ed25519 key or related operation failed validation.
    #[error(transparent)]
    Ed25519(#[from] ed25519_dalek::ed25519::Error),

    /// An underlying secp256k1 operation failed.
    #[error(transparent)]
    Secp256k1(#[from] secp256k1::Error),

    /// A BLS12-381 error code returned by `blst`.
    #[error("Bls12318 error{0}")]
    Bls12318(String),

    /// The input slice length differs from the target array length.
    #[error(transparent)]
    ArrayTryFrom(#[from] core::array::TryFromSliceError),

    /// Invalid secret key bytes, including an invalid scalar where secp256k1 is required.
    #[error("Invalid secret key")]
    InvalidSecretKey,

    /// Public key parsing or conversion failed, including in [`crate::PublicKey::from_bytes`].
    #[error("Invalid public key")]
    InvalidPublicKey,

    /// Signature parsing or verification failed.
    #[error("Invalid signature")]
    InvalidSignature,

    /// Invalid [`crate::Address`] encoding or byte layout.
    #[error("Invalid address")]
    InvalidAddress,

    /// A hex string has an invalid length or contains invalid characters.
    #[error("invalid hex")]
    InvalidHex,
}

/// Crate-wide [`std::result::Result`] with [`enum@Error`] as the error type.
pub type Result<T> = std::result::Result<T, Error>;

impl From<blst::BLST_ERROR> for Error {
    fn from(e: blst::BLST_ERROR) -> Self {
        Self::Bls12318(format!("{:?}", e))
    }
}
