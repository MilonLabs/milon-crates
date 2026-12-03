//! Internal FN-DSA-512 support for key sizes, key generation, signing, and verification.
//!
//! Uses `DOMAIN_NONE` and `HASH_ID_RAW` for raw message bytes, without legacy Falcon hashing.

use crate::{
    error::{Error, Result},
    serde_fixed_bytes::Bytes,
};
use core::num::NonZeroU32;
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, HASH_ID_RAW, KeyPairGenerator, KeyPairGenerator512, SigningKey,
    SigningKey512, VerifyingKey, VerifyingKey512, sign_key_size, signature_size, vrfy_key_size,
};
use rand_core::{CryptoRng, Error as RngError, OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length of an encoded FN-DSA-512 verification key in bytes.
pub const FN_DSA512_VRFY_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_512);
/// Length of an encoded FN-DSA-512 signing key in bytes.
pub const FN_DSA512_SIGN_KEY_LEN: usize = sign_key_size(FN_DSA_LOGN_512);
/// Length of an FN-DSA-512 signature in bytes.
pub const FN_DSA512_SIG_LEN: usize = signature_size(FN_DSA_LOGN_512);

pub type PublicKeyBytesFnDsa512 = Bytes<FN_DSA512_VRFY_KEY_LEN>;
pub type SignatureBytesFnDsa512 = Bytes<FN_DSA512_SIG_LEN>;

/// An encoded FN-DSA-512 signing key that is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretKeyBytesFnDsa512([u8; FN_DSA512_SIGN_KEY_LEN]);

impl AsRef<[u8]> for SecretKeyBytesFnDsa512 {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SecretKeyBytesFnDsa512 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKeyBytesFnDsa512([redacted])")
    }
}

/// Generates an FN-DSA-512 key pair in `(signing_key, verification_key)` order.
pub fn keygen512() -> (SecretKeyBytesFnDsa512, PublicKeyBytesFnDsa512) {
    keygen512_with_rng(&mut OsRng)
}

/// FN-DSA v1 key generation consumes a single 32-byte seed.
struct SeedRng(Option<Zeroizing<[u8; 32]>>);

impl RngCore for SeedRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest)
            .expect("FN-DSA v1 keygen must request a single 32-byte seed");
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), RngError> {
        const INVALID_REQUEST: NonZeroU32 = NonZeroU32::new(RngError::CUSTOM_START).unwrap();
        let output =
            <&mut [u8; 32]>::try_from(dest).map_err(|_| RngError::from(INVALID_REQUEST))?;
        let seed = self
            .0
            .take()
            .ok_or_else(|| RngError::from(INVALID_REQUEST))?;
        output.copy_from_slice(&*seed);
        Ok(())
    }
}

impl CryptoRng for SeedRng {}

/// Deterministically generates an FN-DSA-512 key pair from a 32-byte seed.
pub fn keygen512_from_seed(seed: [u8; 32]) -> (SecretKeyBytesFnDsa512, PublicKeyBytesFnDsa512) {
    keygen512_with_rng(&mut SeedRng(Some(Zeroizing::new(seed))))
}

/// Generate a key pair into its fixed-size buffers using the supplied cryptographic RNG.
pub fn keygen512_with_rng<R: rand_core::CryptoRng + rand_core::RngCore>(
    rng: &mut R,
) -> (SecretKeyBytesFnDsa512, PublicKeyBytesFnDsa512) {
    let mut kg = KeyPairGenerator512::default();
    let mut sign_key = SecretKeyBytesFnDsa512([0; FN_DSA512_SIGN_KEY_LEN]);
    let mut vrfy_key = PublicKeyBytesFnDsa512::default();
    kg.keygen(FN_DSA_LOGN_512, rng, &mut sign_key.0, &mut *vrfy_key);
    (sign_key, vrfy_key)
}

/// Validates and copies the verification key bytes.
pub fn normalize_vrfy_key512(raw: &[u8]) -> Result<PublicKeyBytesFnDsa512> {
    if raw.len() != FN_DSA512_VRFY_KEY_LEN {
        return Err(Error::InvalidPublicKey);
    }
    if VerifyingKey512::decode(raw).is_none() {
        return Err(Error::InvalidPublicKey);
    }
    Ok(Bytes::from(
        <[u8; FN_DSA512_VRFY_KEY_LEN]>::try_from(raw).map_err(|_| Error::InvalidPublicKey)?,
    ))
}

/// Validates and copies the signing key bytes.
pub fn normalize_sign_key512(raw: &[u8]) -> Result<SecretKeyBytesFnDsa512> {
    if raw.len() != FN_DSA512_SIGN_KEY_LEN {
        return Err(Error::InvalidSecretKey);
    }
    if SigningKey512::decode(raw).is_none() {
        return Err(Error::InvalidSecretKey);
    }
    Ok(SecretKeyBytesFnDsa512(
        <[u8; FN_DSA512_SIGN_KEY_LEN]>::try_from(raw).map_err(|_| Error::InvalidSecretKey)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_are_redacted_and_can_be_zeroized() {
        let mut key = SecretKeyBytesFnDsa512([42; FN_DSA512_SIGN_KEY_LEN]);
        assert_eq!(format!("{key:?}"), "SecretKeyBytesFnDsa512([redacted])");
        key.zeroize();
        assert_eq!(key.as_ref(), &[0; FN_DSA512_SIGN_KEY_LEN]);
    }

    #[test]
    fn keygen512_from_seed_is_deterministic_and_verifies() {
        let (sk1, vk1) = keygen512_from_seed([7u8; 32]);
        let (sk2, vk2) = keygen512_from_seed([7u8; 32]);
        let (_, vk3) = keygen512_from_seed([8u8; 32]);
        assert_eq!(sk1.as_ref(), sk2.as_ref());
        assert_eq!(vk1.as_ref(), vk2.as_ref());
        assert_ne!(vk1.as_ref(), vk3.as_ref());

        let msg = b"deterministic fn-dsa512 test";
        let sig = sign512(&sk1, msg).unwrap();
        verify512(&vk1, &sig, msg).unwrap();
    }
}

/// Derives the encoded verification key from an encoded signing key.
pub fn vrfy_key_from_sign_key512(
    sign_key: &SecretKeyBytesFnDsa512,
) -> Result<PublicKeyBytesFnDsa512> {
    let sk = SigningKey512::decode(sign_key.as_ref()).ok_or(Error::InvalidSecretKey)?;
    let mut vrfy_key = PublicKeyBytesFnDsa512::default();
    sk.to_verifying_key(&mut *vrfy_key);
    Ok(vrfy_key)
}

/// Signs the raw bytes of `msg` without additional BLAKE3 hashing.
///
/// Reuse [`CachedSigningKey512`] for repeated signing to avoid decoding the key each time.
pub fn sign512(sign_key: &SecretKeyBytesFnDsa512, msg: &[u8]) -> Result<SignatureBytesFnDsa512> {
    let mut sk = SigningKey512::decode(sign_key.as_ref()).ok_or(Error::InvalidSecretKey)?;
    Ok(sign_decoded(&mut sk, msg))
}

fn sign_decoded(sk: &mut SigningKey512, msg: &[u8]) -> SignatureBytesFnDsa512 {
    let mut sig = SignatureBytesFnDsa512::default();
    sk.sign(&mut OsRng, &DOMAIN_NONE, &HASH_ID_RAW, msg, &mut *sig);
    sig
}

/// Verifies a signature over the same message bytes used by [`sign512`].
///
/// Reuse [`CachedVerifyingKey512`] for repeated verification.
pub fn verify512(
    vrfy_key: &PublicKeyBytesFnDsa512,
    sig: &SignatureBytesFnDsa512,
    msg: &[u8],
) -> Result<()> {
    CachedVerifyingKey512::decode(vrfy_key)?.verify(sig, msg)
}

/// A decoded FN-DSA-512 signing key with a reusable basis buffer.
pub struct CachedSigningKey512 {
    inner: std::sync::Mutex<SigningKey512>,
}

impl std::fmt::Debug for CachedSigningKey512 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CachedSigningKey512")
    }
}

impl CachedSigningKey512 {
    pub fn decode(sign_key: &SecretKeyBytesFnDsa512) -> Result<Self> {
        let sk = SigningKey512::decode(sign_key.as_ref()).ok_or(Error::InvalidSecretKey)?;
        Ok(Self {
            inner: std::sync::Mutex::new(sk),
        })
    }

    pub fn sign(&self, msg: &[u8]) -> Result<SignatureBytesFnDsa512> {
        let mut sk = self.inner.lock().map_err(|_| Error::InvalidSecretKey)?;
        Ok(sign_decoded(&mut sk, msg))
    }
}

/// A decoded FN-DSA-512 verification key.
#[derive(Clone)]
pub struct CachedVerifyingKey512 {
    inner: VerifyingKey512,
}

impl std::fmt::Debug for CachedVerifyingKey512 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CachedVerifyingKey512")
    }
}

impl CachedVerifyingKey512 {
    pub fn decode(vrfy_key: &PublicKeyBytesFnDsa512) -> Result<Self> {
        let vk = VerifyingKey512::decode(vrfy_key.as_ref()).ok_or(Error::InvalidPublicKey)?;
        Ok(Self { inner: vk })
    }

    pub fn verify(&self, sig: &SignatureBytesFnDsa512, msg: &[u8]) -> Result<()> {
        if self
            .inner
            .verify(sig.as_ref(), &DOMAIN_NONE, &HASH_ID_RAW, msg)
        {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}
