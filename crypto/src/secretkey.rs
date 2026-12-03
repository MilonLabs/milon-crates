//! Secret keys for secp256k1, Ed25519, and BLS (32-byte seeds) and FN-DSA-512 (1281-byte signing keys).
//!
//! - [`SecretKey::new`] and [`SecretKey::from_bytes_secp`] produce [`SecretKey::Classical`] with a valid secp256k1 scalar.
//! - [`SecretKey::new_pure`] generates an unrestricted 32-byte seed.
//! - [`SecretKey::new_fn_dsa512`] generates an FN-DSA-512 key pair and returns the signing key.
//! - [`SecretKey::from_bytes`] selects the key type by length (32 or 1281 bytes).

use crate::{
    PublicKey, SECP256K1,
    error::{Error, Result},
    fn_dsa::{
        self, CachedSigningKey512, FN_DSA512_SIGN_KEY_LEN, normalize_sign_key512, sign512,
        vrfy_key_from_sign_key512,
    },
    signature::Signature,
};
use ed25519_dalek::Signer;
use rand::{TryRng, rngs::SysRng};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length in bytes of the seed shared by the classical algorithms.
pub const SECRET_KEY_CLASSICAL_SIZE: usize = 32;
/// Legacy alias for [`SECRET_KEY_CLASSICAL_SIZE`].
pub const SECRET_KEY_SIZE: usize = SECRET_KEY_CLASSICAL_SIZE;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
#[allow(clippy::large_enum_variant)]
pub enum SecretKey {
    /// A 32-byte seed for secp256k1, Ed25519, or BLS12-381.
    Classical([u8; SECRET_KEY_CLASSICAL_SIZE]),
    /// An FN-DSA-512 signing key of [`fn_dsa::FN_DSA512_SIGN_KEY_LEN`] bytes.
    FnDsa512(fn_dsa::SecretKeyBytesFnDsa512),
}

/// An exported plaintext secret that is zeroized on drop and redacted in debug output.
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// Borrows the exported secret as plaintext.
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    fn into_unprotected_string(mut self) -> String {
        std::mem::take(&mut *self.0)
    }
}

impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretText([redacted])")
    }
}

struct TemporarySecp256k1Key(secp256k1::SecretKey);

impl Drop for TemporarySecp256k1Key {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}

impl SecretKey {
    /// Generates a classical key by sampling until the bytes form a valid secp256k1 scalar, suitable for Ethereum signing.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        loop {
            let mut seed = Zeroizing::new([0u8; SECRET_KEY_CLASSICAL_SIZE]);
            SysRng.try_fill_bytes(&mut *seed).unwrap();
            if secp256k1::SecretKey::from_byte_array(*seed)
                .map(TemporarySecp256k1Key)
                .is_ok()
            {
                return Self::Classical(*seed);
            }
        }
    }

    /// Generates a random 32-byte seed that may fall outside the secp256k1 scalar range.
    pub fn new_pure() -> Self {
        let mut seed = Zeroizing::new([0u8; SECRET_KEY_CLASSICAL_SIZE]);
        SysRng.try_fill_bytes(&mut *seed).unwrap();
        Self::Classical(*seed)
    }

    /// Generates an FN-DSA-512 key pair and returns its signing key.
    pub fn new_fn_dsa512() -> Self {
        Self::new_fn_dsa512_pair().0
    }

    /// Generates an FN-DSA-512 key pair and returns `(signing_key, verification_key)`.
    pub fn new_fn_dsa512_pair() -> (Self, PublicKey) {
        let (sign_key, vrfy_key) = fn_dsa::keygen512();
        (Self::FnDsa512(sign_key), PublicKey::FN_DSA512(vrfy_key))
    }

    /// Deterministically generates an FN-DSA-512 key pair from a 32-byte seed.
    pub fn new_fn_dsa512_pair_from_seed(seed: [u8; 32]) -> (Self, PublicKey) {
        let (sign_key, vrfy_key) = fn_dsa::keygen512_from_seed(seed);
        (Self::FnDsa512(sign_key), PublicKey::FN_DSA512(vrfy_key))
    }

    /// Parses 32 bytes as [`SecretKey::Classical`] or validates 1281 bytes as [`SecretKey::FnDsa512`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] for an unsupported length or invalid FN-DSA encoding.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        match raw.len() {
            SECRET_KEY_CLASSICAL_SIZE => {
                let bytes = <&[u8; SECRET_KEY_CLASSICAL_SIZE]>::try_from(raw)
                    .map_err(|_| Error::InvalidSecretKey)?;
                Ok(Self::Classical(*bytes))
            },
            FN_DSA512_SIGN_KEY_LEN => Ok(Self::FnDsa512(normalize_sign_key512(raw)?)),
            _ => Err(Error::InvalidSecretKey),
        }
    }

    /// Parses 32 bytes as a valid secp256k1 scalar, as required by [`SecretKey::new`].
    pub fn from_bytes_secp(raw: &[u8]) -> Result<Self> {
        let secret = Self::Classical(
            <[u8; SECRET_KEY_CLASSICAL_SIZE]>::try_from(raw)
                .map_err(|_| Error::InvalidSecretKey)?,
        );
        secret.temporary_secp256k1()?;
        Ok(secret)
    }

    /// Borrows the raw secret key bytes.
    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Classical(raw) => raw.as_slice(),
            Self::FnDsa512(raw) => raw.as_ref(),
        }
    }

    /// Borrows the 32-byte seed or returns an error for a variant other than [`SecretKey::Classical`].
    pub fn classical_bytes(&self) -> Result<&[u8; SECRET_KEY_CLASSICAL_SIZE]> {
        match self {
            Self::Classical(raw) => Ok(raw),
            Self::FnDsa512(_) => Err(Error::InvalidSecretKey),
        }
    }

    /// Borrows the 32-byte seed array as an alias for [`SecretKey::classical_bytes`].
    #[inline(always)]
    pub fn to_classical_bytes(&self) -> Result<&[u8; SECRET_KEY_CLASSICAL_SIZE]> {
        self.classical_bytes()
    }

    /// Borrows the FN-DSA-512 signing key or returns an error for a different variant.
    pub fn fn_dsa512_bytes(&self) -> Result<&fn_dsa::SecretKeyBytesFnDsa512> {
        match self {
            Self::FnDsa512(raw) => Ok(raw),
            Self::Classical(_) => Err(Error::InvalidSecretKey),
        }
    }

    /// Converts a classical seed to a native secp256k1 secret key.
    ///
    /// The caller is responsible for clearing the returned copy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] for a different variant or an invalid scalar.
    pub fn to_secp256k1(&self) -> Result<secp256k1::SecretKey> {
        secp256k1::SecretKey::from_byte_array(*self.classical_bytes()?)
            .map_err(|_| Error::InvalidSecretKey)
    }

    fn temporary_secp256k1(&self) -> Result<TemporarySecp256k1Key> {
        self.to_secp256k1().map(TemporarySecp256k1Key)
    }

    #[inline(always)]
    pub fn to_ed25519(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(self.classical_bytes().unwrap())
    }

    /// Derives a BLS12-381 secret key from a [`SecretKey::Classical`] seed.
    ///
    /// Use [`blst::min_pk::SecretKey::from_bytes`] to restore an encoded BLS secret scalar.
    #[inline(always)]
    pub fn to_bls12381(&self) -> blst::min_pk::SecretKey {
        blst::min_pk::SecretKey::key_gen(self.classical_bytes().unwrap(), &[])
            .expect("secret length should be higher")
    }

    /// Derives the secp256k1 public key. Returns [`Error::InvalidSecretKey`] for an invalid secret key.
    pub fn secp256k1_public(&self) -> Result<PublicKey> {
        let secret = self.temporary_secp256k1()?;
        let public = secp256k1::PublicKey::from_secret_key(&SECP256K1, &secret.0);
        Ok(PublicKey::from(&public))
    }

    #[inline(always)]
    pub fn ed25519_public(&self) -> PublicKey {
        let secret = self.to_ed25519();
        let public = ed25519_dalek::VerifyingKey::from(&secret);
        PublicKey::ED25519(public.to_bytes())
    }

    #[inline(always)]
    pub fn bls12381_public(&self) -> PublicKey {
        let secret = self.to_bls12381();
        let public = secret.sk_to_pk();
        PublicKey::BLS12381(crate::serde_fixed_bytes::Bytes::from(public.to_bytes()))
    }

    /// Derives the FN-DSA-512 verification key.
    pub fn fn_dsa512_public(&self) -> Result<PublicKey> {
        let sign_key = self.fn_dsa512_bytes()?;
        Ok(PublicKey::FN_DSA512(vrfy_key_from_sign_key512(sign_key)?))
    }

    /// Signs with secp256k1. A 32-byte message is treated as a digest. Other messages are hashed with BLAKE3 first.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] for a different variant or an invalid scalar.
    pub fn sign_secp256k1(&self, msg: &[u8]) -> Result<Signature> {
        let secret = self.temporary_secp256k1()?;
        let msg_byte = match msg.len() == secp256k1::constants::MESSAGE_SIZE {
            true => <[u8; SECRET_KEY_CLASSICAL_SIZE]>::try_from(msg).unwrap(),
            false => *blake3::hash(msg).as_bytes(),
        };
        let message = secp256k1::Message::from_digest(msg_byte);
        let sig = SECP256K1.sign_ecdsa_recoverable(message, &secret.0);
        Ok(Signature::from(&sig))
    }

    #[inline(always)]
    pub fn sign_ed25519(&self, msg: &[u8]) -> Signature {
        let sig = self.to_ed25519().sign(msg);
        Signature::from(&sig)
    }

    #[inline(always)]
    pub fn sign_bls12381(&self, msg: &[u8]) -> Signature {
        let sig = self.to_bls12381().sign(msg, &[], &[]);
        Signature::from(&sig)
    }

    /// Decodes the FN-DSA-512 key once for repeated signing.
    pub fn fn_dsa512_signer(&self) -> Result<CachedSigningKey512> {
        CachedSigningKey512::decode(self.fn_dsa512_bytes()?)
    }

    /// Signs the raw bytes of `msg` with FN-DSA-512. Reuse [`Self::fn_dsa512_signer`] for repeated signing.
    pub fn sign_fn_dsa512(&self, msg: &[u8]) -> Result<Signature> {
        Ok(Signature::FNDSA512(sign512(self.fn_dsa512_bytes()?, msg)?))
    }

    /// Selects the signing algorithm from `public_key`. Returns [`Error::InvalidSecretKey`] for an incompatible secret key.
    pub fn sign_for(&self, public_key: &PublicKey, msg: &[u8]) -> Result<Signature> {
        match (self, public_key) {
            (Self::Classical(_), PublicKey::ED25519(_)) => Ok(self.sign_ed25519(msg)),
            (Self::Classical(_), PublicKey::SECP256K1(_)) => self.sign_secp256k1(msg),
            (Self::Classical(_), PublicKey::BLS12381(_)) => Ok(self.sign_bls12381(msg)),
            (Self::FnDsa512(_), PublicKey::FN_DSA512(_)) => self.sign_fn_dsa512(msg),
            _ => Err(Error::InvalidSecretKey),
        }
    }

    /// Parses a text byte array, hex of a supported key length, or Base58.
    pub fn from_str_relaxed(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.starts_with('[') {
            let parts = s.trim_matches(&['[', ']'][..]).split(',');
            let len = parts.clone().count();
            if !matches!(len, SECRET_KEY_CLASSICAL_SIZE | FN_DSA512_SIGN_KEY_LEN) {
                return Err(Error::InvalidSecretKey);
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(len));
            for part in parts {
                bytes.push(part.parse::<u8>().map_err(|_| Error::InvalidSecretKey)?);
            }
            return Self::from_bytes(&bytes);
        }
        let byt = s.as_bytes();
        if (byt.len() == SECRET_KEY_CLASSICAL_SIZE * 2 || byt.len() == FN_DSA512_SIGN_KEY_LEN * 2)
            && faster_hex::hex_check(byt)
        {
            let mut raw = Zeroizing::new(vec![0u8; byt.len() / 2]);
            faster_hex::hex_decode(byt, &mut raw)?;
            return Self::from_bytes(&raw);
        }
        let mut raw32 = Zeroizing::new([0u8; SECRET_KEY_CLASSICAL_SIZE]);
        if five8::decode_32(s, &mut raw32).is_ok() {
            return Ok(Self::Classical(*raw32));
        }
        let mut raw = Zeroizing::new(vec![0u8; s.len().min(FN_DSA512_SIGN_KEY_LEN)]);
        let len = bs58::decode(s)
            .onto(raw.as_mut_slice())
            .map_err(|_| Error::InvalidSecretKey)?;
        Self::from_bytes(&raw[..len])
    }

    /// Exports the secret key as plaintext hex.
    pub fn export_hex(&self) -> SecretText {
        SecretText(Zeroizing::new(faster_hex::hex_string(self.as_bytes())))
    }

    /// Exports the secret key as plaintext Base58.
    pub fn export_bs58(&self) -> SecretText {
        SecretText(Zeroizing::new(bs58::encode(self.as_bytes()).into_string()))
    }

    /// Exports the secret key as hex in a plain string.
    ///
    /// # Security considerations
    ///
    /// The string contains the full secret key and is not zeroized on drop. Keep it out of logs and debug output.
    /// Use [`Self::export_hex`] for an export that is zeroized on drop and redacted in debug output.
    pub fn to_hex(&self) -> String {
        self.export_hex().into_unprotected_string()
    }

    /// Exports the secret key as Base58 in a plain string.
    ///
    /// # Security considerations
    ///
    /// The string contains the full secret key and is not zeroized on drop. Keep it out of logs and debug output.
    /// Use [`Self::export_bs58`] for an export that is zeroized on drop and redacted in debug output.
    pub fn to_bs58(&self) -> String {
        self.export_bs58().into_unprotected_string()
    }
}

impl TryFrom<&SecretKey> for secp256k1::SecretKey {
    type Error = Error;

    fn try_from(secret: &SecretKey) -> Result<Self> {
        secret.to_secp256k1()
    }
}

impl<'a> From<&'a SecretKey> for ed25519_dalek::SigningKey {
    fn from(secret: &'a SecretKey) -> Self {
        secret.to_ed25519()
    }
}

impl<'a> From<&'a SecretKey> for blst::min_pk::SecretKey {
    fn from(secret: &'a SecretKey) -> Self {
        secret.to_bls12381()
    }
}

impl<'a> From<&'a secp256k1::SecretKey> for SecretKey {
    fn from(secret: &'a secp256k1::SecretKey) -> Self {
        Self::Classical(secret.secret_bytes())
    }
}

impl<'a> From<&'a ed25519_dalek::SigningKey> for SecretKey {
    fn from(secret: &'a ed25519_dalek::SigningKey) -> Self {
        Self::Classical(secret.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_roundtrip_from_bytes_secp() {
        let sk = SecretKey::new();
        let back = SecretKey::from_bytes_secp(sk.as_bytes()).unwrap();
        assert_eq!(sk.as_bytes(), back.as_bytes());
    }

    #[test]
    fn classical_from_bytes_any_32() {
        let sk = SecretKey::new_pure();
        let back = SecretKey::from_bytes(sk.as_bytes()).unwrap();
        assert!(matches!(back, SecretKey::Classical(_)));
    }

    #[test]
    fn hex_bs58_roundtrip() {
        for sk in [SecretKey::new(), SecretKey::new_fn_dsa512()] {
            let hex = sk.export_hex();
            let from_hex = SecretKey::from_str_relaxed(hex.expose_secret()).unwrap();
            assert_eq!(sk.as_bytes(), from_hex.as_bytes());
            let b58 = sk.export_bs58();
            let from_b58 = SecretKey::from_str_relaxed(b58.expose_secret()).unwrap();
            assert_eq!(sk.as_bytes(), from_b58.as_bytes());
        }
    }

    #[test]
    fn exported_text_redacts_debug_and_wraps_plaintext() {
        let seed = [42; SECRET_KEY_CLASSICAL_SIZE];
        let key = SecretKey::from_bytes(&seed).unwrap();
        let mut hex = key.export_hex();
        assert_eq!(hex.expose_secret(), crate::encode_hex(&seed));
        assert_eq!(format!("{hex:?}"), "SecretText([redacted])");
        hex.0.zeroize();
        assert!(hex.expose_secret().is_empty());

        let base58 = key.export_bs58();
        assert_eq!(base58.expose_secret(), crate::bs58_encode_32(&seed));
        assert_eq!(format!("{base58:?}"), "SecretText([redacted])");
    }

    #[test]
    fn base58_with_only_hex_digits_roundtrips() {
        let seed = [0; SECRET_KEY_CLASSICAL_SIZE];
        let exported = SecretKey::from_bytes(&seed).unwrap().export_bs58();
        let text = exported.expose_secret();
        assert!(faster_hex::hex_check(text.as_bytes()));
        let restored = SecretKey::from_str_relaxed(text).unwrap();
        assert_eq!(restored.classical_bytes().unwrap(), &seed);
    }

    #[test]
    fn bracket_array_from_str() {
        let sk = SecretKey::new();
        let bracket = format!(
            "[{}]",
            sk.classical_bytes()
                .unwrap()
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let back = SecretKey::from_str_relaxed(&bracket).unwrap();
        assert_eq!(sk.as_bytes(), back.as_bytes());
    }

    #[test]
    fn ed25519_sign_verify() {
        let sk = SecretKey::new_pure();
        let pk = sk.ed25519_public();
        let msg = b"hello ed25519";
        let sig = sk.sign_ed25519(msg);
        sig.verify(msg, &pk).unwrap();
        assert!(sig.verify(b"other", &pk).is_err());
    }

    #[test]
    fn secp256k1_sign_verify() {
        let sk = SecretKey::new();
        let pk = sk.secp256k1_public().unwrap();
        let msg = b"hello secp";
        let sig = sk.sign_secp256k1(msg).unwrap();
        sig.verify(msg, &pk).unwrap();
    }

    #[test]
    fn bls12381_sign_verify() {
        let sk = SecretKey::new();
        let pk = sk.bls12381_public();
        let msg = b"hello bls";
        let sig = sk.sign_bls12381(msg);
        sig.verify(msg, &pk).unwrap();
    }

    #[test]
    fn bls12381_derivation_and_scalar_restoration_preserve_public_key() {
        let seed = [42; SECRET_KEY_CLASSICAL_SIZE];
        let classical = SecretKey::from_bytes(&seed).unwrap();
        let derived = classical.to_bls12381();
        let expected = blst::min_pk::SecretKey::key_gen(&seed, &[]).unwrap();
        let restored = blst::min_pk::SecretKey::from_bytes(&derived.to_bytes()).unwrap();

        assert_eq!(derived.to_bytes(), expected.to_bytes());
        assert_eq!(restored.to_bytes(), derived.to_bytes());
        assert_eq!(
            classical.bls12381_public(),
            PublicKey::from(&restored.sk_to_pk())
        );
    }

    #[test]
    fn fn_dsa512_roundtrip() {
        let sk = SecretKey::new_fn_dsa512();
        let pk = sk.fn_dsa512_public().unwrap();
        let msg = b"fn-dsa-512 test message";
        let sig = sk.sign_fn_dsa512(msg).unwrap();
        sig.verify(msg, &pk).unwrap();
        let back = SecretKey::from_bytes(sk.as_bytes()).unwrap();
        assert!(matches!(back, SecretKey::FnDsa512(_)));
    }

    #[test]
    fn prepared_fn_dsa_keys_interoperate_with_one_shot_signatures() {
        let sk = SecretKey::new_fn_dsa512();
        let pk = sk.fn_dsa512_public().unwrap();
        let signer = sk.fn_dsa512_signer().unwrap();
        let verifier = pk.fn_dsa512_verifier().unwrap();
        for msg in [b"one message".as_slice(), b"another message"] {
            let sig = signer.sign(msg).unwrap();
            verifier.verify(&sig, msg).unwrap();
            Signature::FNDSA512(sig).verify(msg, &pk).unwrap();
            let Signature::FNDSA512(sig) = sk.sign_fn_dsa512(msg).unwrap() else {
                unreachable!("FN-DSA signing produces an FN-DSA signature");
            };
            verifier.verify(&sig, msg).unwrap();
            assert!(verifier.verify(&sig, b"wrong message").is_err());
        }
    }

    #[test]
    fn wrong_variant_sign_fails() {
        let classical = SecretKey::new_pure();
        let fn_dsa = SecretKey::new_fn_dsa512();
        assert!(classical.sign_fn_dsa512(b"x").is_err());
        assert!(classical.fn_dsa512_bytes().is_err());
        assert!(fn_dsa.classical_bytes().is_err());
    }

    #[test]
    fn invalid_secret_rejected() {
        assert!(SecretKey::from_bytes_secp(&[0u8; 32]).is_err());
        assert!(SecretKey::from_bytes(&[0u8; 31]).is_err());
    }

    #[test]
    fn from_trait_roundtrip_ed25519() {
        let sk = SecretKey::new_pure();
        let dalek = sk.to_ed25519();
        let sk2: SecretKey = (&dalek).into();
        assert_eq!(
            sk.classical_bytes().unwrap(),
            sk2.classical_bytes().unwrap()
        );
    }

    #[test]
    fn sign_for_ed25519_roundtrip() {
        let sk = SecretKey::new_pure();
        let pk = sk.ed25519_public();
        let msg = b"account auth";
        let sig = sk.sign_for(&pk, msg).unwrap();
        sig.verify(msg, &pk).unwrap();
    }

    #[test]
    fn sign_for_fn_dsa512_roundtrip() {
        let sk = SecretKey::new_fn_dsa512();
        let pk = sk.fn_dsa512_public().unwrap();
        let msg = b"account auth";
        let sig = sk.sign_for(&pk, msg).unwrap();
        sig.verify(msg, &pk).unwrap();
    }

    #[test]
    fn sign_for_sk_pk_mismatch() {
        let classical = SecretKey::new_pure();
        let fn_dsa = SecretKey::new_fn_dsa512();
        let ed_pk = classical.ed25519_public();
        let fn_pk = fn_dsa.fn_dsa512_public().unwrap();
        assert!(classical.sign_for(&fn_pk, b"x").is_err());
        assert!(fn_dsa.sign_for(&ed_pk, b"x").is_err());
    }

    #[test]
    fn sign_for_checks_secp256k1_scalar() {
        let sk = SecretKey::from_bytes(&[0; SECRET_KEY_CLASSICAL_SIZE]).unwrap();
        let pk = SecretKey::new().secp256k1_public().unwrap();
        assert!(matches!(
            sk.sign_for(&pk, b"x"),
            Err(Error::InvalidSecretKey)
        ));
    }

    #[test]
    fn sign_secp256k1_rejects_invalid_scalar_and_key_type() {
        let invalid_scalar = SecretKey::from_bytes(&[0; SECRET_KEY_CLASSICAL_SIZE]).unwrap();
        let wrong_key_type = SecretKey::new_fn_dsa512();
        for sk in [invalid_scalar, wrong_key_type] {
            assert!(matches!(
                sk.sign_secp256k1(b"x"),
                Err(Error::InvalidSecretKey)
            ));
        }
    }

    #[test]
    fn secp256k1_key_conversion_and_derivation_reject_invalid_scalar_and_key_type() {
        let invalid_scalar = SecretKey::from_bytes(&[0; SECRET_KEY_CLASSICAL_SIZE]).unwrap();
        let wrong_key_type = SecretKey::new_fn_dsa512();
        for sk in [&invalid_scalar, &wrong_key_type] {
            assert!(matches!(sk.to_secp256k1(), Err(Error::InvalidSecretKey)));
            assert!(matches!(
                secp256k1::SecretKey::try_from(sk),
                Err(Error::InvalidSecretKey)
            ));
            assert!(matches!(
                sk.secp256k1_public(),
                Err(Error::InvalidSecretKey)
            ));
        }
    }
}
