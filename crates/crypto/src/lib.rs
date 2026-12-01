//! Milon cryptographic primitives for keys, signatures, on-chain addresses, and BLAKE3 derivation.
//!
//! # Modules
//!
//! - [`address`] derives a 20-byte [`Address`] from any [`PublicKey`].
//! - [`hash`] provides domain-separated protocol hashes through [`hash32`] and [`hash64`].
//! - [`publickey`], [`secretkey`], and [`signature`] support secp256k1, Ed25519, BLS12-381 (`min_pk`), and FN-DSA-512.
//! - [`validator_derive`] derives validator BLS and slot 1 Ed25519 keys from an FN-DSA signing key.
//!
//! # Encoding conventions
//!
//! - Human-readable Serde formats generally use Base58. Ed25519 keys and signatures use [`five8`] for 32-byte and 64-byte inputs.
//! - Fixed-size arrays use `[u8; N]` for `N <= 32` and [`serde_fixed_bytes::Bytes`] for larger arrays.
//! - [`human_binary_enum!`] uses `is_human_readable()` to select text or a binary Serde enum.

pub mod address;
pub mod bls_agg;
pub mod error;
pub mod fn_dsa;
pub mod hash;
pub mod publickey;
pub mod random;
pub mod secretkey;
pub mod serde_fixed_bytes;
pub mod serde_human;
pub mod signature;
mod text_encoding;
pub mod validator_derive;

pub use address::Address;
use error::Result;
pub use hash::{hash32, hash32_four, hash32_hasher, hash32_one_part, hash64, rank_take_n};
pub use publickey::PublicKey;
pub use random::secure_random_32;
use std::sync::LazyLock;
pub use validator_derive::{
    VALIDATOR_BLS_IKM_DOMAIN, VALIDATOR_ED25519_IKM_DOMAIN, derive_validator_bls,
    derive_validator_bls_key, derive_validator_bls_public, derive_validator_ed25519,
    derive_validator_ed25519_key,
};

/// Shared secp256k1 context for signing and verification.
pub static SECP256K1: LazyLock<secp256k1::Secp256k1<secp256k1::All>> =
    LazyLock::new(secp256k1::Secp256k1::new);

/// Encodes 32 bytes as Base58 using `five8`, as in [`PublicKey::to_bs58`] for Ed25519.
#[inline(always)]
pub fn bs58_encode_32(bytes: &[u8; 32]) -> String {
    let mut buf = [0u8; 44];
    let len = five8::encode_32(bytes, &mut buf);
    buf[..len as usize].iter().map(|c| *c as char).collect()
}

/// Decodes a Base58 string produced by [`bs58_encode_32`].
///
/// # Errors
///
/// Returns [`error::Error::Five8Base58Decode`] for invalid characters or length.
#[inline(always)]
pub fn bs58_decode_32(str: &str) -> Result<[u8; 32]> {
    let mut buf = [0u8; 32];
    five8::decode_32(str, &mut buf)?;
    Ok(buf)
}

/// Encodes 64 bytes as Base58 using `five8`, as in [`signature::Signature::to_bs58`] for Ed25519.
#[inline(always)]
pub fn bs58_encode_64(bytes: &[u8; 64]) -> String {
    let mut buf = [0u8; 88];
    let len = five8::encode_64(bytes, &mut buf);
    buf[..len as usize].iter().map(|c| *c as char).collect()
}

/// Decodes a Base58 string produced by [`bs58_encode_64`].
///
/// # Errors
///
/// Returns [`error::Error::Five8Base58Decode`] if decoding fails.
#[inline(always)]
pub fn bs58_decode_64(str: &str) -> Result<[u8; 64]> {
    let mut buf = [0u8; 64];
    five8::decode_64(str, &mut buf)?;
    Ok(buf)
}

/// Decodes hex with an optional `0x` prefix using [`faster_hex`], as used by on-chain types.
pub fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s).trim();
    if s.is_empty() || !s.len().is_multiple_of(2) || !faster_hex::hex_check(s.as_bytes()) {
        return Err(error::Error::InvalidHex);
    }
    let mut out = vec![0u8; s.len() / 2];
    faster_hex::hex_decode(s.as_bytes(), &mut out)?;
    Ok(out)
}

/// Encodes bytes as lowercase hex without a `0x` prefix.
#[inline(always)]
pub fn encode_hex(bytes: &[u8]) -> String {
    faster_hex::hex_string(bytes)
}
