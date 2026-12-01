//! Domain-separated derivation of validator slot 1 Ed25519 and BLS keys from an FN-DSA signing key.

use crate::{
    PublicKey, bls_agg,
    fn_dsa::{SecretKeyBytesFnDsa512, normalize_sign_key512},
    hash32_hasher,
    secretkey::SecretKey,
    serde_fixed_bytes::Bytes,
};
use zeroize::Zeroizing;

/// Domain for BLS input key material, as used by the original consensus engine.
pub const VALIDATOR_BLS_IKM_DOMAIN: &[u8] = b"milon.validator.bls.ikm.v1";
/// Domain for the slot 1 Ed25519 seed.
pub const VALIDATOR_ED25519_IKM_DOMAIN: &[u8] = b"milon.validator.ed25519.ikm.v1";

fn derive_material(
    domain: &'static [u8],
    fn_dsa_sk: &SecretKeyBytesFnDsa512,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Zeroizing::new(hash32_hasher(domain));
    hasher.update(fn_dsa_sk.as_ref());
    let hash = Zeroizing::new(hasher.finalize());
    Zeroizing::new(*hash.as_bytes())
}

/// Derives a BLS secret key and compressed public key from a validated FN-DSA signing key. The secret key is zeroized on drop.
pub fn derive_validator_bls_key(
    fn_dsa_sk: &SecretKeyBytesFnDsa512,
) -> (bls_agg::BlsSecretKey, [u8; 48]) {
    let ikm = derive_material(VALIDATOR_BLS_IKM_DOMAIN, fn_dsa_sk);
    bls_agg::keygen_native(&ikm).expect("32-byte BLS key material")
}

/// Derives the slot 1 Ed25519 seed from a validated FN-DSA signing key.
pub fn derive_validator_ed25519_key(fn_dsa_sk: &SecretKeyBytesFnDsa512) -> SecretKey {
    let seed = derive_material(VALIDATOR_ED25519_IKM_DOMAIN, fn_dsa_sk);
    SecretKey::Classical(*seed)
}

/// Derives the transport and BLS voting public keys from the same validated consensus signing key.
pub fn validator_public_keys(source: &SecretKeyBytesFnDsa512) -> (PublicKey, PublicKey) {
    let transport = derive_validator_ed25519_key(source).ed25519_public();
    let (_, bls) = derive_validator_bls_key(source);
    (transport, PublicKey::BLS12381(bls.into()))
}

/// Derives a BLS secret scalar and compressed public key from encoded FN-DSA signing key bytes.
/// The caller must clear the returned scalar. [`derive_validator_bls_key`] returns a key that is zeroized on drop.
///
/// # Panics
///
/// Panics if the bytes do not encode a valid FN-DSA-512 signing key.
pub fn derive_validator_bls(fn_dsa_sk: &[u8]) -> ([u8; 32], [u8; 48]) {
    let source = normalize_sign_key512(fn_dsa_sk).expect("valid FN-DSA-512 signing key");
    let (sk, pk) = derive_validator_bls_key(&source);
    (sk.encoded_scalar(), pk)
}

/// Derives the slot 1 Ed25519 seed from encoded FN-DSA signing key bytes.
///
/// # Panics
///
/// Panics if the bytes do not encode a valid FN-DSA-512 signing key.
pub fn derive_validator_ed25519(fn_dsa_sk: &[u8]) -> SecretKey {
    let source = normalize_sign_key512(fn_dsa_sk).expect("valid FN-DSA-512 signing key");
    derive_validator_ed25519_key(&source)
}

/// Returns the public key derived by [`derive_validator_bls`].
///
/// # Panics
///
/// Panics if the bytes do not encode a valid FN-DSA-512 signing key.
pub fn derive_validator_bls_public(fn_dsa_sk: &[u8]) -> PublicKey {
    let source = normalize_sign_key512(fn_dsa_sk).expect("valid FN-DSA-512 signing key");
    let (_, pk) = derive_validator_bls_key(&source);
    PublicKey::BLS12381(Bytes::from(pk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{fn_dsa, hash32};

    #[test]
    fn derive_is_deterministic_and_domain_separated() {
        let (sk, _) = fn_dsa::keygen512();
        let (bls_a, pk_a) = derive_validator_bls_key(&sk);
        let ikm = Zeroizing::new(hash32(VALIDATOR_BLS_IKM_DOMAIN, [sk.as_ref()]));
        let (bls_b, pk_b) = bls_agg::keygen_native(&ikm).unwrap();
        assert_eq!(format!("{bls_a:?}"), "BlsSecretKey([redacted])");
        assert_eq!(bls_a.sign(b"vote"), bls_b.sign(b"vote"));
        assert_eq!(pk_a, pk_b);
        let (legacy_bls, legacy_pk) = derive_validator_bls(sk.as_ref());
        let legacy_bls = Zeroizing::new(legacy_bls);
        assert_eq!(pk_a, legacy_pk);
        assert_eq!(
            Some(bls_a.sign(b"vote")),
            bls_agg::sign(&legacy_bls, b"vote")
        );
        assert_eq!(derive_validator_bls_public(sk.as_ref()).as_bytes(), &pk_a);

        let ed_a = derive_validator_ed25519_key(&sk);
        let ed_b = Zeroizing::new(hash32(VALIDATOR_ED25519_IKM_DOMAIN, [sk.as_ref()]));
        assert_eq!(ed_a.as_bytes(), ed_b.as_slice());
        assert_eq!(
            derive_validator_ed25519(sk.as_ref()).as_bytes(),
            ed_a.as_bytes()
        );
        assert!(ed_a.as_bytes() != &legacy_bls[..]);
    }

    #[test]
    #[should_panic(expected = "valid FN-DSA-512 signing key")]
    fn raw_bls_derivation_rejects_empty_input() {
        derive_validator_bls(&[]);
    }

    #[test]
    #[should_panic(expected = "valid FN-DSA-512 signing key")]
    fn raw_ed25519_derivation_rejects_invalid_key_encoding() {
        derive_validator_ed25519(&[0; fn_dsa::FN_DSA512_SIGN_KEY_LEN]);
    }
}
