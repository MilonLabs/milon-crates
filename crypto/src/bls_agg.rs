//! BLS12-381 `min_pk` aggregation with the same empty domain separation tag as [`crate::secretkey::SecretKey::sign_bls12381`].

use blst::min_pk::{AggregatePublicKey, AggregateSignature, PublicKey, SecretKey, Signature};

/// Aggregates 96-byte signatures into one signature. Returns `None` for empty input.
pub fn aggregate_sigs(sigs: &[[u8; 96]]) -> Option<[u8; 96]> {
    let (first, rest) = sigs.split_first()?;
    let first = Signature::sig_validate(first, false).ok()?;
    let mut agg = AggregateSignature::from_signature(&first);
    for raw in rest {
        let sig = Signature::from_bytes(raw).ok()?;
        agg.add_signature(&sig, true).ok()?;
    }
    Some(agg.to_signature().to_bytes())
}

/// Verifies an aggregate signature over a single message. Supply one public key in `pks` per signer.
/// Callers must check subgroup membership and either verify proofs of possession or obtain the keys from trusted genesis configuration.
pub fn fast_aggregate_verify(sig: &[u8; 96], msg: &[u8], pks: &[[u8; 48]]) -> bool {
    verify_same_message(
        sig,
        msg,
        pks.iter().map(|pk| PublicKey::from_bytes(pk).ok()),
    )
}

/// A decoded BLS public key with validated subgroup membership.
#[derive(Clone)]
pub struct CachedBlsPublicKey(PublicKey);

impl CachedBlsPublicKey {
    /// Decodes a compressed key and rejects the point at infinity and points outside the subgroup.
    pub fn decode(bytes: &[u8; 48]) -> Option<Self> {
        PublicKey::key_validate(bytes).ok().map(Self)
    }
}

/// Verifies an aggregate signature over a single message using decoded public keys.
/// Callers must verify proofs of possession or obtain the keys from trusted genesis configuration.
pub fn fast_aggregate_verify_cached(
    sig: &[u8; 96],
    msg: &[u8],
    pks: &[CachedBlsPublicKey],
) -> bool {
    verify_same_message(sig, msg, pks.iter().map(|pk| Some(pk.0)))
}

fn verify_same_message(
    sig: &[u8; 96],
    msg: &[u8],
    mut pks: impl ExactSizeIterator<Item = Option<PublicKey>>,
) -> bool {
    if pks.len() == 0 {
        return false;
    }
    let Ok(sig) = Signature::from_bytes(sig) else {
        return false;
    };
    let Some(Some(first)) = pks.next() else {
        return false;
    };
    let Some(second) = pks.next() else {
        return sig.aggregate_verify(true, &[msg], &[], &[&first], false)
            == blst::BLST_ERROR::BLST_SUCCESS;
    };
    let mut aggregate = AggregatePublicKey::from_public_key(&first);
    for pk in std::iter::once(second).chain(pks) {
        let Some(pk) = pk else {
            return false;
        };
        if aggregate.add_public_key(&pk, false).is_err() {
            return false;
        }
    }
    let public = aggregate.to_public_key();
    sig.aggregate_verify(true, &[msg], &[], &[&public], false) == blst::BLST_ERROR::BLST_SUCCESS
}

/// Checks that the input encodes a 48-byte compressed subgroup point distinct from infinity.
pub fn validate_public_key(bytes: &[u8]) -> bool {
    bytes.len() == 48 && PublicKey::key_validate(bytes).is_ok()
}

/// A vote signature verified against a committee member's public key.
#[derive(Clone, Debug)]
pub struct VerifiedVoteSignature(Signature);

impl VerifiedVoteSignature {
    /// The caller must obtain `pk` from a validated and authenticated committee.
    pub fn verify(sig: &[u8; 96], msg: &[u8], pk: &[u8; 48]) -> Option<Self> {
        let sig = Signature::sig_validate(sig, true).ok()?;
        let pk = PublicKey::from_bytes(pk).ok()?;
        (sig.aggregate_verify(false, &[msg], &[], &[&pk], false) == blst::BLST_ERROR::BLST_SUCCESS)
            .then_some(Self(sig))
    }
}

/// Aggregates verified votes. The caller must collect votes for the same message and remove duplicates.
pub fn aggregate_verified_votes<'a>(
    sigs: impl IntoIterator<Item = &'a VerifiedVoteSignature>,
) -> Option<[u8; 96]> {
    let mut sigs = sigs.into_iter();
    let mut aggregate = AggregateSignature::from_signature(&sigs.next()?.0);
    for sig in sigs {
        aggregate.add_signature(&sig.0, false).ok()?;
    }
    Some(aggregate.to_signature().to_bytes())
}

/// A BLS `min_pk` signing key that is zeroized on drop and redacted in debug output.
pub struct BlsSecretKey(SecretKey);

impl std::fmt::Debug for BlsSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BlsSecretKey([redacted])")
    }
}

impl BlsSecretKey {
    /// Signs a message with the decoded BLS secret key.
    pub fn sign(&self, msg: &[u8]) -> [u8; 96] {
        self.0.sign(msg, &[], &[]).to_bytes()
    }

    pub(crate) fn encoded_scalar(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

/// Generates a `min_pk` secret key and compressed public key from 32 bytes of input key material.
pub fn keygen(ikm: &[u8; 32]) -> Option<([u8; 32], [u8; 48])> {
    let (sk, pk) = keygen_native(ikm)?;
    Some((sk.encoded_scalar(), pk))
}

pub(crate) fn keygen_native(ikm: &[u8; 32]) -> Option<(BlsSecretKey, [u8; 48])> {
    let sk = SecretKey::key_gen(ikm, &[]).ok()?;
    let pk = sk.sk_to_pk().to_bytes();
    Some((BlsSecretKey(sk), pk))
}

/// Signs `msg` with a 32-byte secret key.
pub fn sign(sk: &[u8; 32], msg: &[u8]) -> Option<[u8; 96]> {
    let sk = SecretKey::from_bytes(sk).ok()?;
    Some(BlsSecretKey(sk).sign(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash32;

    #[test]
    fn aggregate_verifies_same_message() {
        let ikm0 = hash32(b"t", [b"0".as_slice()]);
        let ikm1 = hash32(b"t", [b"1".as_slice()]);
        let (sk0, pk0) = keygen(&ikm0).unwrap();
        let (sk1, pk1) = keygen(&ikm1).unwrap();
        let msg = b"slot";
        let s0 = sign(&sk0, msg).unwrap();
        let s1 = sign(&sk1, msg).unwrap();
        let agg = aggregate_sigs(&[s0, s1]).unwrap();
        assert!(fast_aggregate_verify(&agg, msg, &[pk0, pk1]));
        assert!(!fast_aggregate_verify(&agg, b"other", &[pk0, pk1]));
        assert!(fast_aggregate_verify(&s0, msg, &[pk0]));
        assert!(!fast_aggregate_verify(&s0, msg, &[]));
        assert!(!fast_aggregate_verify(&agg, msg, &[pk0, [0; 48]]));
        let cached = [pk0, pk1].map(|pk| CachedBlsPublicKey::decode(&pk).unwrap());
        assert!(fast_aggregate_verify_cached(&agg, msg, &cached));
        assert!(fast_aggregate_verify_cached(&s0, msg, &cached[..1]));
        assert!(!fast_aggregate_verify_cached(&s0, msg, &cached[1..]));
        assert!(!fast_aggregate_verify_cached(&s0, msg, &[]));
        assert!(CachedBlsPublicKey::decode(&[0; 48]).is_none());
        let verified0 = VerifiedVoteSignature::verify(&s0, msg, &pk0).unwrap();
        let verified1 = VerifiedVoteSignature::verify(&s1, msg, &pk1).unwrap();
        assert!(VerifiedVoteSignature::verify(&s0, b"other", &pk0).is_none());
        assert_eq!(
            aggregate_verified_votes([&verified1, &verified0]),
            Some(agg)
        );
    }

    #[test]
    fn rejects_invalid_bls_points() {
        let (sk, pk) = keygen(&[1; 32]).unwrap();
        assert!(validate_public_key(&pk));
        let uncompressed = PublicKey::from_bytes(&pk).unwrap().serialize();
        assert!(!validate_public_key(&uncompressed));
        let mut infinity = [0; 48];
        infinity[0] = 0xC0;
        assert!(!validate_public_key(&infinity));

        let mut outside_subgroup = [0; 96];
        outside_subgroup[0] = 0x80;
        outside_subgroup[95] = 2;
        let point = Signature::from_bytes(&outside_subgroup).unwrap();
        assert_eq!(
            point.validate(false),
            Err(blst::BLST_ERROR::BLST_POINT_NOT_IN_GROUP)
        );
        let signature = sign(&sk, b"message").unwrap();
        assert!(aggregate_sigs(&[outside_subgroup, signature]).is_none());
        assert!(aggregate_sigs(&[signature, outside_subgroup]).is_none());
    }
}
