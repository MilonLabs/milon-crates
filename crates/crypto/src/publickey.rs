//! Public keys for secp256k1 (33 bytes), Ed25519 (32 bytes), BLS12-381 `min_pk` (48 bytes), and FN-DSA-512 (897 bytes).
//!
//! - [`PublicKey::from_bytes`] selects the algorithm by input length.
//! - For Ed25519, [`PublicKey::to_bs58`] uses the `five8` encoder in [`crate::bs58_encode_32`].
//! - [`PublicKey::from_str_relaxed`] accepts hex with an optional `0x` prefix or standard Base58.

use crate::{
    bs58_encode_32,
    error::{self, Error, Result},
    fn_dsa::{self, CachedVerifyingKey512, FN_DSA512_VRFY_KEY_LEN, normalize_vrfy_key512},
    serde_fixed_bytes::Bytes,
    text_encoding,
};
use std::fmt;

const PUBLICKEY_SECP256K1_SIZE: usize = 33;
const PUBLICKEY_ED25519_SIZE: usize = 32;
const PUBLICKEY_BLS12381_SIZE: usize = 48;

/// Compressed secp256k1 key with a `0x02` or `0x03` prefix and a 32-byte x-coordinate.
pub type PublicKeyBytesSecp256k1 = Bytes<PUBLICKEY_SECP256K1_SIZE>;
/// Compressed Ed25519 public key bytes.
pub type PublicKeyBytesEd25519 = [u8; PUBLICKEY_ED25519_SIZE];
/// BLS12-381 `min_pk` public key bytes.
pub type PublicKeyBytesBls12381 = Bytes<PUBLICKEY_BLS12381_SIZE>;
/// FN-DSA-512 verification key bytes.
pub type PublicKeyBytesFnDsa512 = fn_dsa::PublicKeyBytesFnDsa512;

crate::human_binary_enum! {
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    #[allow(non_camel_case_types)]
    pub enum PublicKey {
        /// Compressed secp256k1 public key.
        SECP256K1(PublicKeyBytesSecp256k1),
        /// Ed25519 verification key.
        ED25519(PublicKeyBytesEd25519),
        /// BLS12-381 `min_pk` public key in its 48-byte compressed encoding.
        BLS12381(PublicKeyBytesBls12381),
        /// FN-DSA-512 verification key.
        FN_DSA512(PublicKeyBytesFnDsa512),
    }
    human_to = to_bs58,
    human_from = PublicKey::from_str_relaxed,
}

impl Default for PublicKey {
    fn default() -> Self {
        Self::ED25519([0u8; PUBLICKEY_ED25519_SIZE])
    }
}

impl PublicKey {
    /// Borrows the underlying fixed-size key as a byte slice.
    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::SECP256K1(raw) => &raw[..],
            Self::ED25519(raw) => &raw[..],
            Self::BLS12381(raw) => &raw[..],
            Self::FN_DSA512(raw) => &raw[..],
        }
    }

    /// Copies [`PublicKey::as_bytes`] into a new vector.
    #[inline(always)]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    /// Selects the algorithm by length and parses its public key encoding.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPublicKey`] for an unsupported length or a decoding error for an invalid key.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        match raw.len() {
            PUBLICKEY_ED25519_SIZE => Ok(Self::ED25519(
                ed25519_dalek::VerifyingKey::from_bytes(
                    &<[u8; PUBLICKEY_ED25519_SIZE]>::try_from(raw)?,
                )?
                .to_bytes(),
            )),
            PUBLICKEY_BLS12381_SIZE => Ok(Self::BLS12381(Bytes::from(
                blst::min_pk::PublicKey::from_bytes(raw)?.to_bytes(),
            ))),
            PUBLICKEY_SECP256K1_SIZE => Ok(Self::SECP256K1(Bytes::from(
                secp256k1::PublicKey::from_slice(raw)?.serialize(),
            ))),
            FN_DSA512_VRFY_KEY_LEN => Ok(Self::FN_DSA512(normalize_vrfy_key512(raw)?)),
            _ => Err(Error::InvalidPublicKey),
        }
    }

    /// Encodes the public key as lowercase hex without a `0x` prefix.
    #[inline(always)]
    pub fn to_hex(&self) -> String {
        faster_hex::hex_string(self.as_bytes())
    }

    /// Encodes Ed25519 with [`crate::bs58_encode_32`] and other keys with [`bs58`].
    #[inline(always)]
    pub fn to_bs58(&self) -> String {
        match self {
            Self::ED25519(raw) => bs58_encode_32(raw),
            _ => bs58::encode(self.as_bytes()).into_string(),
        }
    }

    /// Decodes the key as a [`secp256k1::PublicKey`].
    ///
    /// # Errors
    ///
    /// Returns an error if the variant or the secp256k1 encoding is invalid.
    #[inline(always)]
    pub fn to_secp256k1(&self) -> Result<secp256k1::PublicKey> {
        match self {
            Self::SECP256K1(raw) => {
                secp256k1::PublicKey::from_slice(raw.as_ref()).map_err(|_| Error::InvalidPublicKey)
            },
            _ => Err(Error::InvalidPublicKey),
        }
    }

    /// Decodes an [`ed25519_dalek::VerifyingKey`]. Returns an error for a different variant or invalid encoding.
    #[inline(always)]
    pub fn to_ed25519(&self) -> Result<ed25519_dalek::VerifyingKey> {
        match self {
            Self::ED25519(raw) => {
                ed25519_dalek::VerifyingKey::from_bytes(raw).map_err(|_| Error::InvalidPublicKey)
            },
            _ => Err(Error::InvalidPublicKey),
        }
    }

    /// Decodes a [`blst::min_pk::PublicKey`]. Returns an error for a different variant or invalid encoding.
    #[inline(always)]
    pub fn to_bls12381(&self) -> Result<blst::min_pk::PublicKey> {
        match self {
            Self::BLS12381(raw) => blst::min_pk::PublicKey::from_bytes(raw.as_ref())
                .map_err(|_| Error::InvalidPublicKey),
            _ => Err(Error::InvalidPublicKey),
        }
    }

    /// Borrows the verification key bytes of a [`PublicKey::FN_DSA512`] key.
    #[inline(always)]
    pub fn to_fn_dsa512(&self) -> Result<&PublicKeyBytesFnDsa512> {
        match self {
            Self::FN_DSA512(raw) => Ok(raw),
            _ => Err(Error::InvalidPublicKey),
        }
    }

    /// Decodes an FN-DSA-512 public key once for repeated verification.
    pub fn fn_dsa512_verifier(&self) -> Result<CachedVerifyingKey512> {
        CachedVerifyingKey512::decode(self.to_fn_dsa512()?)
    }

    /// Parses hex with an optional `0x` prefix or Base58.
    ///
    /// # Errors
    ///
    /// Returns a decoding error if the text is invalid or [`PublicKey::from_bytes`] rejects the decoded key.
    pub fn from_str_relaxed(s: &str) -> Result<Self> {
        let mut output = [0; FN_DSA512_VRFY_KEY_LEN];
        let raw = text_encoding::decode(s, &mut output, |len| {
            matches!(
                len,
                PUBLICKEY_ED25519_SIZE
                    | PUBLICKEY_SECP256K1_SIZE
                    | PUBLICKEY_BLS12381_SIZE
                    | FN_DSA512_VRFY_KEY_LEN
            )
        })
        .ok_or(Error::InvalidPublicKey)?;
        Self::from_bytes(raw)
    }
}

impl TryFrom<PublicKey> for secp256k1::PublicKey {
    type Error = error::Error;

    fn try_from(pk: PublicKey) -> Result<Self> {
        pk.to_secp256k1()
    }
}

impl TryFrom<PublicKey> for ed25519_dalek::VerifyingKey {
    type Error = error::Error;

    fn try_from(pk: PublicKey) -> Result<Self> {
        pk.to_ed25519()
    }
}

impl TryFrom<PublicKey> for blst::min_pk::PublicKey {
    type Error = error::Error;

    fn try_from(pk: PublicKey) -> Result<Self> {
        pk.to_bls12381()
    }
}

impl<'a> From<&'a secp256k1::PublicKey> for PublicKey {
    fn from(pk: &'a secp256k1::PublicKey) -> Self {
        Self::SECP256K1(Bytes::from(pk.serialize()))
    }
}

impl<'a> From<&'a ed25519_dalek::VerifyingKey> for PublicKey {
    fn from(pk: &'a ed25519_dalek::VerifyingKey) -> Self {
        Self::ED25519(pk.to_bytes())
    }
}

impl<'a> From<&'a blst::min_pk::PublicKey> for PublicKey {
    fn from(pk: &'a blst::min_pk::PublicKey) -> Self {
        Self::BLS12381(Bytes::from(pk.to_bytes()))
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_bs58())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secretkey::SecretKey;

    fn ed25519_pk() -> PublicKey {
        SecretKey::new_pure().ed25519_public()
    }

    fn secp_pk() -> PublicKey {
        SecretKey::new().secp256k1_public().unwrap()
    }

    #[test]
    fn malformed_public_key_encodings_return_errors() {
        let secp = PublicKey::SECP256K1(Bytes::default());
        assert!(matches!(secp.to_secp256k1(), Err(Error::InvalidPublicKey)));
        let bls = PublicKey::BLS12381(Bytes::default());
        assert!(matches!(bls.to_bls12381(), Err(Error::InvalidPublicKey)));
    }

    fn bls_pk() -> PublicKey {
        SecretKey::new().bls12381_public()
    }

    fn fn_dsa_pk() -> PublicKey {
        SecretKey::new_fn_dsa512().fn_dsa512_public().unwrap()
    }

    #[test]
    fn ed25519_from_bytes_roundtrip() {
        let pk = ed25519_pk();
        let back = PublicKey::from_bytes(pk.as_bytes()).unwrap();
        assert_eq!(pk, back);
        assert_eq!(pk.to_bytes(), back.to_bytes());
    }

    #[test]
    fn secp256k1_from_bytes_roundtrip() {
        let pk = secp_pk();
        let back = PublicKey::from_bytes(pk.as_bytes()).unwrap();
        assert_eq!(pk, back);
    }

    #[test]
    fn bls12381_from_bytes_roundtrip() {
        let pk = bls_pk();
        let back = PublicKey::from_bytes(pk.as_bytes()).unwrap();
        assert_eq!(pk, back);
    }

    #[test]
    fn from_bytes_wrong_len() {
        assert!(PublicKey::from_bytes(&[]).is_err());
        assert!(PublicKey::from_bytes(&[0u8; 31]).is_err());
        assert!(PublicKey::from_bytes(&[0u8; 47]).is_err());
    }

    #[test]
    fn public_keys_parse_hex_and_base58_for_every_algorithm() {
        for key in [secp_pk(), ed25519_pk(), bls_pk(), fn_dsa_pk()] {
            let hex = key.to_hex();
            for text in [format!(" 0X{hex} "), format!("0x{hex}"), hex, key.to_bs58()] {
                assert_eq!(PublicKey::from_str_relaxed(&text).unwrap(), key);
            }
        }
    }

    #[test]
    fn fn_dsa512_from_bytes_roundtrip() {
        let pk = fn_dsa_pk();
        let back = PublicKey::from_bytes(pk.as_bytes()).unwrap();
        assert_eq!(pk, back);
    }

    #[test]
    fn wrong_variant_conversions() {
        let pk_ed = ed25519_pk();
        assert!(pk_ed.to_secp256k1().is_err());
        assert!(pk_ed.to_bls12381().is_err());
        assert!(pk_ed.to_fn_dsa512().is_err());
        let pk_secp = secp_pk();
        assert!(pk_secp.to_ed25519().is_err());
        let pk_fn = fn_dsa_pk();
        assert!(pk_fn.to_ed25519().is_err());
    }

    #[test]
    fn serde_json_human_roundtrip() {
        for pk in [ed25519_pk(), secp_pk(), bls_pk(), fn_dsa_pk()] {
            let json = serde_json::to_string(&pk).unwrap();
            assert_eq!(json, serde_json::to_string(&pk.to_bs58()).unwrap());
            let back: PublicKey = serde_json::from_str(&json).unwrap();
            assert_eq!(pk, back);
        }
    }

    #[test]
    fn serde_postcard_roundtrip() {
        for pk in [ed25519_pk(), secp_pk(), bls_pk(), fn_dsa_pk()] {
            let buf = postcard::to_allocvec(&pk).unwrap();
            let back: PublicKey = postcard::from_bytes(&buf).unwrap();
            assert_eq!(pk, back);
        }
    }

    #[test]
    fn try_into_native_keys() {
        let ed = ed25519_pk();
        let _: ed25519_dalek::VerifyingKey = ed.to_ed25519().unwrap();
        let s = secp_pk();
        let _: secp256k1::PublicKey = s.to_secp256k1().unwrap();
        let b = bls_pk();
        let _: blst::min_pk::PublicKey = b.to_bls12381().unwrap();
    }

    #[test]
    fn from_trait_and_roundtrip() {
        let sk = SecretKey::new_pure();
        let signing = sk.to_ed25519();
        let vk = ed25519_dalek::VerifyingKey::from(&signing);
        let pk = PublicKey::from(&vk);
        assert_eq!(pk, PublicKey::from_bytes(pk.as_bytes()).unwrap());
    }
}
