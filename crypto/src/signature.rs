//! Signature types and batch verification for the supported algorithms.
//!
//! # Signature sizes
//!
//! - **65 bytes** for recoverable secp256k1 ECDSA in Ethereum-compatible compact layout.
//! - **64 bytes** for Ed25519 (see [`crate::bs58_encode_64`] and [`Signature::to_bs58`]).
//! - **96 bytes** for BLS12-381 `min_pk`.
//! - **666 bytes** for FN-DSA-512.
//!
//! # Text encoding
//!
//! [`Signature::from_str_relaxed`] accepts hex of a supported length with an optional `0x` prefix, or standard Base58.
//!
//! # Batch verification
//!
//! [`verify_batch`] verifies each signature individually. [`verify_ed25519_batch_strict`] uses the Ed25519 batch equation.

use crate::{
    PublicKey, SECP256K1, bs58_encode_64,
    error::{Error, Result},
    fn_dsa::{self, FN_DSA512_SIG_LEN},
    serde_fixed_bytes::Bytes,
    text_encoding,
};

const SIGNATURE_SECP256K1_SIZE: usize = 65;
const SECP256K1_RECOVERY_ID_OFFSET: u8 = 27;
const SIGNATURE_ED25519_SIZE: usize = 64;
const SIGNATURE_BLS12381_SIZE: usize = 96;

/// FN-DSA-512 signature bytes.
pub type SignatureBytesFnDsa512 = fn_dsa::SignatureBytesFnDsa512;

/// A 65-byte recoverable secp256k1 signature.
pub type SignatureBytesSecp256k1 = Bytes<SIGNATURE_SECP256K1_SIZE>;
/// A 64-byte Ed25519 signature.
pub type SignatureBytesEd25519 = Bytes<SIGNATURE_ED25519_SIZE>;
/// A 96-byte BLS12-381 `min_pk` signature.
pub type SignatureBytesBls12381 = Bytes<SIGNATURE_BLS12381_SIZE>;

crate::human_binary_enum! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[allow(non_camel_case_types)]
    pub enum Signature {
        SECP256K1(SignatureBytesSecp256k1),
        ED25519(SignatureBytesEd25519),
        BLS12381(SignatureBytesBls12381),
        FNDSA512(SignatureBytesFnDsa512),
    }
    human_to = to_bs58,
    human_from = Signature::from_str_relaxed,
}

impl Signature {
    /// Returns the discriminant for grouping signatures by algorithm before batch processing.
    #[inline(always)]
    pub fn variant_discriminant(&self) -> std::mem::Discriminant<Self> {
        std::mem::discriminant(self)
    }

    /// Borrows the signature bytes.
    #[inline(always)]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::SECP256K1(raw) => &raw[..],
            Self::ED25519(raw) => &raw[..],
            Self::BLS12381(raw) => &raw[..],
            Self::FNDSA512(raw) => &raw[..],
        }
    }

    /// Copies the signature bytes into a new vector.
    #[inline(always)]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    /// Selects the signature algorithm by its encoded length (64, 65, 96, or 666 bytes).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSignature`] for an unsupported length.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        match raw.len() {
            SIGNATURE_ED25519_SIZE => Ok(Self::ED25519(Bytes::from(
                <[u8; SIGNATURE_ED25519_SIZE]>::try_from(raw)?,
            ))),
            SIGNATURE_BLS12381_SIZE => Ok(Self::BLS12381(Bytes::from(<[u8;
                SIGNATURE_BLS12381_SIZE]>::try_from(
                raw
            )?))),
            FN_DSA512_SIG_LEN => Ok(Self::FNDSA512(Bytes::from(
                <[u8; FN_DSA512_SIG_LEN]>::try_from(raw)?,
            ))),
            SIGNATURE_SECP256K1_SIZE => Ok(Self::SECP256K1(Bytes::from(<[u8;
                SIGNATURE_SECP256K1_SIZE]>::try_from(
                raw
            )?))),
            _ => Err(Error::InvalidSignature),
        }
    }

    /// Decodes the compact signature and its trailing recovery ID (`27..=30`).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSignature`] for a different variant or invalid signature encoding.
    #[inline(always)]
    pub fn to_secp256k1(&self) -> Result<secp256k1::ecdsa::RecoverableSignature> {
        match self {
            Self::SECP256K1(raw) => {
                let recid = secp256k1::ecdsa::RecoveryId::try_from(
                    i32::from(raw[64]) - i32::from(SECP256K1_RECOVERY_ID_OFFSET),
                )
                .map_err(|_| Error::InvalidSignature)?;
                secp256k1::ecdsa::RecoverableSignature::from_compact(&raw[..64], recid)
                    .map_err(|_| Error::InvalidSignature)
            },
            _ => Err(Error::InvalidSignature),
        }
    }

    /// # Errors
    ///
    /// Returns [`Error::InvalidSignature`] for a variant other than Ed25519.
    #[inline(always)]
    pub fn to_ed25519(&self) -> Result<ed25519_dalek::Signature> {
        match self {
            Self::ED25519(raw) => Ok(ed25519_dalek::Signature::from_bytes(raw)),
            _ => Err(Error::InvalidSignature),
        }
    }

    /// # Errors
    ///
    /// Returns [`Error::InvalidSignature`] for a different variant or invalid BLS signature encoding.
    #[inline(always)]
    pub fn to_bls12381(&self) -> Result<blst::min_pk::Signature> {
        match self {
            Self::BLS12381(raw) => blst::min_pk::Signature::from_bytes(raw.as_ref())
                .map_err(|_| Error::InvalidSignature),
            _ => Err(Error::InvalidSignature),
        }
    }

    /// Encodes the signature as lowercase hex without a `0x` prefix.
    #[inline(always)]
    pub fn to_hex(&self) -> String {
        faster_hex::hex_string(self.as_bytes())
    }

    /// Encodes Ed25519 with [`crate::bs58_encode_64`] and other signatures with [`bs58`].
    #[inline(always)]
    pub fn to_bs58(&self) -> String {
        match self {
            Self::ED25519(raw) => bs58_encode_64(raw),
            _ => bs58::encode(self.as_bytes()).into_string(),
        }
    }

    /// Parses hex with an optional `0x` prefix or Base58.
    ///
    /// # Errors
    ///
    /// Returns an error if the input cannot be decoded into a payload accepted by [`Signature::from_bytes`].
    pub fn from_str_relaxed(s: &str) -> Result<Self> {
        let mut output = [0; FN_DSA512_SIG_LEN];
        let raw = text_encoding::decode(s, &mut output, |len| {
            matches!(
                len,
                SIGNATURE_ED25519_SIZE
                    | SIGNATURE_SECP256K1_SIZE
                    | SIGNATURE_BLS12381_SIZE
                    | FN_DSA512_SIG_LEN
            )
        })
        .ok_or(Error::InvalidSignature)?;
        Self::from_bytes(raw)
    }

    /// Verifies `msg` against `pubkey` using the hashing rules of the corresponding signing method.
    ///
    /// For secp256k1, verification uses the first 64 bytes and the supplied public key. The final byte is used for key recovery.
    ///
    /// For CPU-specific optimizations in dependencies, build with `RUSTFLAGS='-C target-cpu=native'`.
    ///
    /// # Errors
    ///
    /// Returns an error if the public key has the wrong type, key decoding fails, or the signature fails verification.
    pub fn verify(&self, msg: &[u8], pubkey: &PublicKey) -> Result<()> {
        match self {
            Self::SECP256K1(raw) => {
                let sig = secp256k1::ecdsa::Signature::from_compact(&raw[..64])
                    .map_err(|_| Error::InvalidSignature)?;
                let pk = pubkey.to_secp256k1()?;
                let msg_byte = match msg.len() == secp256k1::constants::MESSAGE_SIZE {
                    true => <[u8; secp256k1::constants::MESSAGE_SIZE]>::try_from(msg).unwrap(),
                    false => *blake3::hash(msg).as_bytes(),
                };
                let msg = secp256k1::Message::from_digest(msg_byte);
                SECP256K1
                    .verify_ecdsa(msg, &sig, &pk)
                    .map_err(|_| Error::InvalidSignature)
            },
            Self::ED25519(raw) => {
                let sig = ed25519_dalek::Signature::from_bytes(raw);
                let pk = pubkey.to_ed25519()?;
                pk.verify_strict(msg, &sig).map_err(|_| {
                    if pk.is_weak() {
                        Error::InvalidPublicKey
                    } else {
                        Error::InvalidSignature
                    }
                })
            },
            Self::BLS12381(_) => {
                let sig = self.to_bls12381()?;
                let pk = pubkey.to_bls12381()?;
                if sig.verify(true, msg, &[], &[], &pk, true) == blst::BLST_ERROR::BLST_SUCCESS {
                    Ok(())
                } else {
                    Err(Error::InvalidSignature)
                }
            },
            Self::FNDSA512(raw) => {
                let pk = pubkey.to_fn_dsa512()?;
                fn_dsa::verify512(pk, raw, msg)
            },
        }
    }
}

/// Verifies equal-length slices of signatures, messages, and public keys. An empty batch succeeds.
///
/// Checks each signature strictly in input order and returns the first error.
/// Use [`verify_ed25519_batch_strict`] for the Ed25519 batch equation.
pub fn verify_batch(sigs: &[&Signature], msgs: &[&[u8]], pubkeys: &[PublicKey]) -> Result<()> {
    if sigs.len() != msgs.len() || msgs.len() != pubkeys.len() {
        return Err(Error::InvalidSignature);
    }
    for ((sig, msg), pk) in sigs.iter().zip(msgs).zip(pubkeys) {
        sig.verify(msg, pk)?;
    }
    Ok(())
}

/// Uses the strict batch equation for Ed25519 and falls back to [`verify_batch`] for other inputs.
/// The batch equation uses 128-bit coefficients derived from the entire batch for cryptographic soundness.
pub fn verify_ed25519_batch_strict(
    sigs: &[&Signature],
    msgs: &[&[u8]],
    pubkeys: &[PublicKey],
) -> Result<()> {
    if sigs.len() != msgs.len() || sigs.len() != pubkeys.len() {
        return Err(Error::InvalidSignature);
    }
    if sigs.len() > 1 && sigs.iter().all(|sig| matches!(sig, Signature::ED25519(_))) {
        let mut keys: Vec<ed25519_dalek::VerifyingKey> = Vec::with_capacity(sigs.len());
        let mut signatures = Vec::with_capacity(sigs.len());
        for (sig, pk) in sigs.iter().zip(pubkeys) {
            let sig = sig.to_ed25519()?;
            let PublicKey::ED25519(bytes) = pk else { break };
            let pk = match keys.last() {
                Some(previous) if previous.as_bytes() == bytes => *previous,
                _ => {
                    let Ok(key) = pk.to_ed25519() else { break };
                    if !ed25519_batch_point(&key.to_edwards()) {
                        break;
                    }
                    key
                },
            };
            if !ed25519_batch_r(&sig) {
                break;
            }
            keys.push(pk);
            signatures.push(sig);
        }
        if signatures.len() == sigs.len() {
            return ed25519_dalek::verify_batch(msgs, &signatures, &keys)
                .map_err(|_| Error::InvalidSignature);
        }
    }
    verify_batch(sigs, msgs, pubkeys)
}

fn ed25519_batch_r(sig: &ed25519_dalek::Signature) -> bool {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    let encoded = CompressedEdwardsY(*sig.r_bytes());
    let Some(r) = encoded.decompress() else {
        return false;
    };
    // Strict verification compares the original R bytes to a canonical encoding.
    r.compress() == encoded && ed25519_batch_point(&r)
}

fn ed25519_batch_point(point: &curve25519_dalek::edwards::EdwardsPoint) -> bool {
    use curve25519_dalek::traits::IsIdentity;
    // In the prime-order subgroup the identity is the only small-order point.
    // Mixed-order inputs need individual verification: reducing batch coefficients
    // modulo the prime order does not preserve their torsion components.
    !point.is_identity() && point.is_torsion_free()
}

impl<'a> TryFrom<&'a Signature> for secp256k1::ecdsa::RecoverableSignature {
    type Error = Error;

    fn try_from(pk: &'a Signature) -> Result<Self> {
        pk.to_secp256k1()
    }
}

impl<'a> TryFrom<&'a Signature> for ed25519_dalek::Signature {
    type Error = Error;

    fn try_from(pk: &'a Signature) -> Result<Self> {
        pk.to_ed25519()
    }
}

impl<'a> TryFrom<&'a Signature> for blst::min_pk::Signature {
    type Error = Error;

    fn try_from(pk: &'a Signature) -> Result<Self> {
        pk.to_bls12381()
    }
}

impl<'a> From<&'a secp256k1::ecdsa::RecoverableSignature> for Signature {
    fn from(sig: &'a secp256k1::ecdsa::RecoverableSignature) -> Self {
        let (recid, sig) = sig.serialize_compact();
        let mut raw = [0x0; 65];
        raw[0..64].copy_from_slice(&sig);
        raw[64] = i32::from(recid) as u8 + SECP256K1_RECOVERY_ID_OFFSET;
        Self::SECP256K1(Bytes::from(raw))
    }
}

impl<'a> From<&'a ed25519_dalek::Signature> for Signature {
    fn from(sig: &'a ed25519_dalek::Signature) -> Self {
        Self::ED25519(Bytes::from(sig.to_bytes()))
    }
}

impl<'a> From<&'a blst::min_pk::Signature> for Signature {
    fn from(sig: &'a blst::min_pk::Signature) -> Self {
        Self::BLS12381(Bytes::from(sig.to_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secretkey::SecretKey;

    #[test]
    fn ed25519_sig_from_bytes_roundtrip() {
        let sk = SecretKey::new_pure();
        let pk = sk.ed25519_public();
        let msg = b"m";
        let sig = sk.sign_ed25519(msg);
        assert_eq!(sig, Signature::from_bytes(sig.as_bytes()).unwrap());
        sig.verify(msg, &pk).unwrap();
        assert_eq!(sig.variant_discriminant(), sig.variant_discriminant());
    }

    #[test]
    fn secp256k1_sig_from_bytes_and_verify() {
        let sk = SecretKey::new();
        let pk = sk.secp256k1_public().unwrap();
        let msg = b"verify secp";
        let sig = sk.sign_secp256k1(msg).unwrap();
        assert_eq!(sig, Signature::from_bytes(sig.as_bytes()).unwrap());
        sig.verify(msg, &pk).unwrap();
    }

    #[test]
    fn bls12381_sig_from_bytes_and_verify() {
        let sk = SecretKey::new();
        let pk = sk.bls12381_public();
        let msg = b"bls msg";
        let sig = sk.sign_bls12381(msg);
        assert_eq!(sig, Signature::from_bytes(sig.as_bytes()).unwrap());
        sig.verify(msg, &pk).unwrap();
    }

    #[test]
    fn ed25519_hex_and_bs58_roundtrip() {
        let sk = SecretKey::new_pure();
        let pk = sk.ed25519_public();
        let sig = sk.sign_ed25519(b"x");
        let h = sig.to_hex();
        let s1 = Signature::from_str_relaxed(&h).unwrap();
        s1.verify(b"x", &pk).unwrap();
        let b58 = sig.to_bs58();
        let s2 = Signature::from_str_relaxed(&b58).unwrap();
        assert_eq!(sig.as_bytes(), s2.as_bytes());
        let s3 = Signature::from_str_relaxed(&format!("0x{h}")).unwrap();
        assert_eq!(sig.as_bytes(), s3.as_bytes());
    }

    #[test]
    fn serde_json_and_postcard() {
        let sk = SecretKey::new_pure();
        let pk = sk.ed25519_public();
        let sig = sk.sign_ed25519(b"serde");
        let sig_bytes = sig.as_bytes().to_vec();
        let j = serde_json::to_string(&sig).unwrap();
        let back: Signature = serde_json::from_str(&j).unwrap();
        assert_eq!(sig_bytes, back.as_bytes());
        back.verify(b"serde", &pk).unwrap();

        let buf = postcard::to_allocvec(&sig).unwrap();
        let back2: Signature = postcard::from_bytes(&buf).unwrap();
        back2.verify(b"serde", &pk).unwrap();
    }

    #[test]
    fn verify_batch_empty_ok() {
        verify_batch(&[], &[], &[]).unwrap();
        verify_ed25519_batch_strict(&[], &[], &[]).unwrap();
    }

    #[test]
    fn verify_batch_length_mismatch() {
        let sk = SecretKey::new_pure();
        let pk = sk.ed25519_public();
        let sig = sk.sign_ed25519(b"a");
        assert!(verify_batch(&[&sig], &[&b"a"[..], &b"b"[..]], &[pk]).is_err());
        assert!(verify_ed25519_batch_strict(&[&sig], &[b"a", b"b"], &[pk]).is_err());
    }

    #[test]
    fn verify_batch_ed25519_three() {
        let mut sigs = Vec::new();
        let mut msgs: Vec<Vec<u8>> = Vec::new();
        let mut pks = Vec::new();
        for i in 0u8..3 {
            let sk = SecretKey::new_pure();
            let pk = sk.ed25519_public();
            let m = vec![i, i, i];
            let sig = sk.sign_ed25519(&m);
            sigs.push(sig);
            msgs.push(m);
            pks.push(pk);
        }
        let r: Vec<&Signature> = sigs.iter().collect();
        let mref: Vec<&[u8]> = msgs.iter().map(|v| v.as_slice()).collect();
        verify_batch(&r, &mref, &pks).unwrap();
    }

    #[test]
    fn ed25519_batch_matches_strict_checks_at_any_position() {
        use curve25519_dalek::constants::EIGHT_TORSION;

        let key = SecretKey::from_bytes(&[42; 32]).unwrap();
        let pk = key.ed25519_public();
        let msg = b"batch regression".as_slice();
        let sig = key.sign_ed25519(msg);
        let native = sig.to_ed25519().unwrap();
        let verifying = pk.to_ed25519().unwrap();
        assert!(ed25519_batch_r(&native));
        assert!(ed25519_batch_point(&verifying.to_edwards()));
        let mixed_order = (verifying.to_edwards() + EIGHT_TORSION[1]).compress();
        let mixed_pk = PublicKey::ED25519(mixed_order.to_bytes());
        assert!(!ed25519_batch_point(
            &mixed_pk.to_ed25519().unwrap().to_edwards()
        ));
        let replace_r = |r: [u8; 32]| {
            let mut raw = native.to_bytes();
            raw[..32].copy_from_slice(&r);
            Signature::from_bytes(&raw).unwrap()
        };
        let mut invalid_scalar = native.to_bytes();
        invalid_scalar[32..].fill(255);
        for (candidate, public, message) in [
            (sig.clone(), pk, msg),
            (sig.clone(), pk, b"different".as_slice()),
            (sig.clone(), key.secp256k1_public().unwrap(), msg),
            (sig.clone(), PublicKey::ED25519([0; 32]), msg),
            (sig.clone(), mixed_pk, msg),
            (replace_r(mixed_order.to_bytes()), pk, msg),
            (replace_r(EIGHT_TORSION[0].compress().to_bytes()), pk, msg),
            (replace_r([255; 32]), pk, msg),
            (Signature::from_bytes(&invalid_scalar).unwrap(), pk, msg),
        ] {
            let expected = candidate
                .verify(message, &public)
                .map_err(|e| e.to_string());
            for i in 0..3 {
                let mut sigs = [&sig; 3];
                let mut keys = [pk; 3];
                let mut msgs = [msg; 3];
                sigs[i] = &candidate;
                keys[i] = public;
                msgs[i] = message;
                for check in [verify_batch, verify_ed25519_batch_strict] {
                    assert_eq!(
                        check(&sigs, &msgs, &keys).map_err(|e| e.to_string()),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn verify_batch_secp256k1_two() {
        let sk1 = SecretKey::new();
        let pk1 = sk1.secp256k1_public().unwrap();
        let m1 = b"one";
        let sig1 = sk1.sign_secp256k1(m1).unwrap();
        let sk2 = SecretKey::new();
        let pk2 = sk2.secp256k1_public().unwrap();
        let m2 = b"two";
        let sig2 = sk2.sign_secp256k1(m2).unwrap();
        verify_batch(&[&sig1, &sig2], &[&m1[..], &m2[..]], &[pk1, pk2]).unwrap();
    }

    #[test]
    fn verify_batch_bls12381_two() {
        let sk1 = SecretKey::new();
        let pk1 = sk1.bls12381_public();
        let m1 = b"bm1";
        let sig1 = sk1.sign_bls12381(m1);
        let sk2 = SecretKey::new();
        let pk2 = sk2.bls12381_public();
        let m2 = b"bm2";
        let sig2 = sk2.sign_bls12381(m2);
        verify_batch(&[&sig1, &sig2], &[&m1[..], &m2[..]], &[pk1, pk2]).unwrap();
    }

    #[test]
    fn invalid_signature_variant_methods() {
        let sk = SecretKey::new_pure();
        let sig = sk.sign_ed25519(b"z");
        assert!(sig.to_secp256k1().is_err());
        assert!(sig.to_bls12381().is_err());
    }

    #[test]
    fn malformed_signatures_return_errors_after_decoding() {
        let sk = SecretKey::new();
        let mut raw = [u8::MAX; SIGNATURE_SECP256K1_SIZE];
        raw[64] = SECP256K1_RECOVERY_ID_OFFSET;
        let secp = Signature::from_bytes(&raw).unwrap();
        assert!(matches!(secp.to_secp256k1(), Err(Error::InvalidSignature)));
        assert!(matches!(
            secp.verify(b"message", &sk.secp256k1_public().unwrap()),
            Err(Error::InvalidSignature)
        ));

        let encoded = postcard::to_allocvec(&Signature::BLS12381(Bytes::default())).unwrap();
        let bls: Signature = postcard::from_bytes(&encoded).unwrap();
        assert!(matches!(bls.to_bls12381(), Err(Error::InvalidSignature)));
        assert!(matches!(
            bls.verify(b"message", &sk.bls12381_public()),
            Err(Error::InvalidSignature)
        ));
    }

    #[test]
    fn malformed_ed25519_key_returns_error_in_both_verifiers() {
        let msg = b"message".as_slice();
        let sig = SecretKey::new_pure().sign_ed25519(msg);
        let mut bytes = [0; 32];
        bytes[0] = 2;
        let pk = PublicKey::ED25519(bytes);
        assert!(matches!(sig.verify(msg, &pk), Err(Error::InvalidPublicKey)));
        assert!(matches!(
            verify_batch(&[&sig], &[msg], &[pk]),
            Err(Error::InvalidPublicKey)
        ));
    }

    #[test]
    fn weak_ed25519_key_returns_error_in_both_verifiers() {
        let msg = b"message".as_slice();
        let sig = SecretKey::new_pure().sign_ed25519(msg);
        let pk = PublicKey::ED25519([0; 32]);
        assert!(pk.to_ed25519().unwrap().is_weak());
        assert!(matches!(sig.verify(msg, &pk), Err(Error::InvalidPublicKey)));
        assert!(matches!(
            verify_batch(&[&sig], &[msg], &[pk]),
            Err(Error::InvalidPublicKey)
        ));
    }

    #[test]
    fn try_into_native_signatures() {
        let sk = SecretKey::new_pure();
        let sig = sk.sign_ed25519(b"t");
        let _: ed25519_dalek::Signature = (&sig).try_into().unwrap();
        let sk_s = SecretKey::new();
        let sig_s = sk_s.sign_secp256k1(b"t2").unwrap();
        let _: secp256k1::ecdsa::RecoverableSignature = (&sig_s).try_into().unwrap();
        let sk_b = SecretKey::new();
        let sig_b = sk_b.sign_bls12381(b"t3");
        let _: blst::min_pk::Signature = (&sig_b).try_into().unwrap();
    }

    #[test]
    fn secp256k1_recovery_ids_roundtrip() {
        use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};

        let (_, compact) = SecretKey::new()
            .sign_secp256k1(b"message")
            .unwrap()
            .to_secp256k1()
            .unwrap()
            .serialize_compact();
        for (id, encoded_id) in [
            (RecoveryId::Zero, 27),
            (RecoveryId::One, 28),
            (RecoveryId::Two, 29),
            (RecoveryId::Three, 30),
        ] {
            let native = RecoverableSignature::from_compact(&compact, id).unwrap();
            let sig = Signature::from(&native);
            assert_eq!(sig.as_bytes()[64], encoded_id);
            assert_eq!(
                sig.to_secp256k1().unwrap().serialize_compact(),
                (id, compact)
            );
        }
    }

    #[test]
    fn secp256k1_recovery_rejects_invalid_ids() {
        let sk = SecretKey::new();
        let pk = sk.secp256k1_public().unwrap();
        let msg = b"message";
        let Signature::SECP256K1(mut raw) = sk.sign_secp256k1(msg).unwrap() else {
            panic!("expected secp256k1 signature");
        };
        for invalid_id in [0, 1, 26, 31, u8::MAX] {
            raw[64] = invalid_id;
            let sig = Signature::SECP256K1(raw);
            assert!(matches!(sig.to_secp256k1(), Err(Error::InvalidSignature)));
            assert!(sig.verify(msg, &pk).is_ok());
        }
    }

    #[test]
    fn fn_dsa512_sig_roundtrip_and_verify() {
        let sk = SecretKey::new_fn_dsa512();
        let pk = sk.fn_dsa512_public().unwrap();
        let msg = b"fn-dsa sig test";
        let sig = sk.sign_fn_dsa512(msg).unwrap();
        assert_eq!(sig, Signature::from_bytes(sig.as_bytes()).unwrap());
        sig.verify(msg, &pk).unwrap();
        assert!(sig.verify(b"other", &pk).is_err());
        let ed_pk = SecretKey::new_pure().ed25519_public();
        assert!(sig.verify(msg, &ed_pk).is_err());
    }

    #[test]
    fn verify_batch_fn_dsa512_two() {
        let sk1 = SecretKey::new_fn_dsa512();
        let pk1 = sk1.fn_dsa512_public().unwrap();
        let m1 = b"fd1";
        let sig1 = sk1.sign_fn_dsa512(m1).unwrap();
        let sk2 = SecretKey::new_fn_dsa512();
        let pk2 = sk2.fn_dsa512_public().unwrap();
        let m2 = b"fd2";
        let sig2 = sk2.sign_fn_dsa512(m2).unwrap();
        verify_batch(&[&sig1, &sig2], &[&m1[..], &m2[..]], &[pk1, pk2]).unwrap();
    }
}
