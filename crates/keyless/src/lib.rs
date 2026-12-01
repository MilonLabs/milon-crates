//! Keyless identity derivation primitives (MIP-29).
//!
//! On-chain code and clients share deterministic functions for deriving the audience
//! hash, address seed, session ID, and ephemeral commitment. The address seed, audience
//! hash, and nonce commitment use BN254 Poseidon. The session ID uses
//! [`milon_crypto::hash32`]. These functions perform no I/O.
//!
//! Keyless ZK uses these native derivations as the reference for claim validation.
//! The proof circuit protects JWT privacy.
//!
//! [`ephemeral_commitment`] accepts every key type represented by [`PublicKey`],
//! including Ed25519, secp256k1, BLS12-381, and FN-DSA-512.

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use light_poseidon::{Poseidon, PoseidonHasher};
use milon_crypto::{Address, PublicKey, hash32};

/// Domain for identity-bound session IDs.
pub const KEYLESS_SID_DOMAIN: &[u8] = b"milon.keyless.session.v1";

/// Stable numeric domains for the circomlib-compatible BN254 Poseidon sponge.
pub const KEYLESS_POSEIDON_ADDRESS_DOMAIN: u64 = 1;
pub const KEYLESS_POSEIDON_AUDIENCE_DOMAIN: u64 = 2;
pub const KEYLESS_POSEIDON_EPHEMERAL_DOMAIN: u64 = 3;
pub const KEYLESS_ADDRESS_HASH_CAPACITY: usize = 558;
pub const KEYLESS_AUDIENCE_HASH_CAPACITY: usize = 279;
pub const KEYLESS_EPHEMERAL_HASH_CAPACITY: usize = 992;
pub const KEYLESS_MAX_AUDIENCE_BYTES: usize = 256;
/// Maximum number of audiences accepted from an OIDC JWT `aud` claim.
/// The bound keeps the ZK circuit's audience-array parsing fixed-size.
pub const KEYLESS_MAX_AUDIENCE_COUNT: usize = 8;
pub const KEYLESS_MAX_SUBJECT_BYTES: usize = 256;
pub const KEYLESS_ADDRESS_TRANSCRIPT_BYTES: usize = 32 + 4 + 256 + 4 + 256;
pub const KEYLESS_AUDIENCE_TRANSCRIPT_BYTES: usize = 4 + 256;

/// Hash bounded byte strings with circomlib's BN254 Poseidon parameters.
///
/// The transcript starts with `state = Poseidon(domain, byte_length, capacity)`, followed by
/// `state = Poseidon(state, chunk_0, ..., chunk_10)` for each batch. Missing
/// chunks in the final batch are zero. Thirty-one-byte chunks are below the
/// BN254 modulus. Eleven chunks are
/// absorbed per Poseidon call (12 inputs including the chaining state), and the
/// explicit byte length distinguishes partial final chunks and trailing zero
/// bytes.
pub fn keyless_poseidon_hash(domain: u64, capacity: usize, bytes: &[u8]) -> [u8; 32] {
    assert!(
        bytes.len() <= capacity,
        "Keyless Poseidon input exceeds its fixed capacity"
    );
    let mut init = Poseidon::<Fr>::new_circom(3)
        .expect("circomlib BN254 Poseidon with three inputs is available");
    let mut state = init
        .hash(&[
            Fr::from(domain),
            Fr::from(bytes.len() as u64),
            Fr::from(capacity as u64),
        ])
        .expect("three-input Poseidon hash accepts the fixed arity");
    let mut poseidon = Poseidon::<Fr>::new_circom(12)
        .expect("circomlib BN254 Poseidon with twelve inputs is available");
    let chunk_count = capacity.div_ceil(31);
    for first_chunk in (0..chunk_count).step_by(11) {
        let mut inputs = Vec::with_capacity(12);
        inputs.push(state);
        for chunk_index in first_chunk..first_chunk + 11 {
            let offset = chunk_index * 31;
            let end = (offset + 31).min(capacity);
            let chunk = if offset < bytes.len() {
                &bytes[offset..end.min(bytes.len())]
            } else {
                &[]
            };
            inputs.push(Fr::from_le_bytes_mod_order(chunk));
        }
        state = poseidon
            .hash(&inputs)
            .expect("twelve-input Poseidon hash accepts the fixed arity");
    }
    let encoded = state.into_bigint().to_bytes_le();
    encoded
        .try_into()
        .expect("BN254 scalar field serializes to 32 little-endian bytes")
}

/// Derive the keyless address seed with the versioned Poseidon transcript.
///
/// The derivation uses no pepper. The audience forms part of the identity namespace
/// and prevents one OIDC client from creating a session for another client's on-chain account.
/// Pass the seed to [`address_from_seed`] to obtain the account address.
#[inline]
pub fn derive_address_seed(provider_id: &[u8; 32], audience: &str, sub: &str) -> [u8; 32] {
    assert!(audience.len() <= KEYLESS_MAX_AUDIENCE_BYTES);
    assert!(sub.len() <= KEYLESS_MAX_SUBJECT_BYTES);
    let audience_len = (audience.len() as u32).to_be_bytes();
    let sub_len = (sub.len() as u32).to_be_bytes();
    let mut transcript = Vec::with_capacity(KEYLESS_ADDRESS_TRANSCRIPT_BYTES);
    transcript.extend_from_slice(provider_id);
    transcript.extend_from_slice(&audience_len);
    transcript.extend_from_slice(audience.as_bytes());
    transcript.resize(32 + 4 + KEYLESS_MAX_AUDIENCE_BYTES, 0);
    transcript.extend_from_slice(&sub_len);
    transcript.extend_from_slice(sub.as_bytes());
    transcript.resize(KEYLESS_ADDRESS_TRANSCRIPT_BYTES, 0);
    keyless_poseidon_hash(
        KEYLESS_POSEIDON_ADDRESS_DOMAIN,
        KEYLESS_ADDRESS_HASH_CAPACITY,
        &transcript,
    )
}

/// Derive the session ID by hashing the provider ID, address seed, and session public key
/// bytes with [`KEYLESS_SID_DOMAIN`].
///
/// Deterministic derivation makes `authenticate` idempotent. Replaying the same JWT
/// upserts the same session.
#[inline]
pub fn derive_session_id(
    provider_id: &[u8; 32],
    address_seed: &[u8; 32],
    session_pubkey: &PublicKey,
) -> [u8; 32] {
    hash32(
        KEYLESS_SID_DOMAIN,
        [
            &provider_id[..],
            &address_seed[..],
            session_pubkey.as_bytes(),
        ],
    )
}

/// Compute the Poseidon commitment for the JWT nonce. It binds the provider ID, audience
/// hash, ephemeral public key type and bytes, and big-endian expiry timestamp.
///
/// The public key encoding contains the proof key type code, the length as a big-endian
/// `u32`, and the raw public key bytes, in that order.
#[inline]
pub fn ephemeral_commitment(
    provider_id: &[u8; 32],
    audience_hash: &[u8; 32],
    ephemeral_pk: &PublicKey,
    expiry_ms: u64,
) -> [u8; 32] {
    let key_type = proof_key_type(ephemeral_pk);
    let key = ephemeral_pk.as_bytes();
    let mut transcript = Vec::with_capacity(32 + 32 + 1 + 4 + key.len() + 8);
    transcript.extend_from_slice(provider_id);
    transcript.extend_from_slice(audience_hash);
    transcript.push(key_type);
    transcript.extend_from_slice(&(key.len() as u32).to_be_bytes());
    transcript.extend_from_slice(key);
    transcript.extend_from_slice(&expiry_ms.to_be_bytes());
    keyless_poseidon_hash(
        KEYLESS_POSEIDON_EPHEMERAL_DOMAIN,
        KEYLESS_EPHEMERAL_HASH_CAPACITY,
        &transcript,
    )
}

/// Account address for a proven Keyless identity.
pub fn address_from_seed(seed: &[u8; 32]) -> Address {
    Address::from_account_material(b"milon.address.keyless.v1", seed)
}

pub fn derive_keyless_address(provider_id: &[u8; 32], audience: &str, sub: &str) -> Address {
    address_from_seed(&derive_address_seed(provider_id, audience, sub))
}

/// Key type in the proof transcript and JWT nonce commitment.
pub fn proof_key_type(key: &PublicKey) -> u8 {
    match key {
        PublicKey::SECP256K1(_) => 1,
        PublicKey::ED25519(_) => 2,
        PublicKey::BLS12381(_) => 3,
        PublicKey::FN_DSA512(_) => 4,
    }
}

pub fn audience_hash(audience: &str) -> [u8; 32] {
    assert!(audience.len() <= KEYLESS_MAX_AUDIENCE_BYTES);
    let len = (audience.len() as u32).to_be_bytes();
    let mut transcript = Vec::with_capacity(KEYLESS_AUDIENCE_TRANSCRIPT_BYTES);
    transcript.extend_from_slice(&len);
    transcript.extend_from_slice(audience.as_bytes());
    transcript.resize(KEYLESS_AUDIENCE_TRANSCRIPT_BYTES, 0);
    keyless_poseidon_hash(
        KEYLESS_POSEIDON_AUDIENCE_DOMAIN,
        KEYLESS_AUDIENCE_HASH_CAPACITY,
        &transcript,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_first_address_candidate_uses_the_protocol_retry() {
        let mut seed = [0; 32];
        seed[..8].copy_from_slice(&422u64.to_be_bytes());
        assert_eq!(hash32(b"milon.address.keyless.v1", [&seed])[0], 0xFF);
        assert_eq!(
            milon_crypto::encode_hex(&address_from_seed(&seed).digest),
            "9cc12c1d19a4c4b439fa35093f04b0980f8b1845"
        );
        assert_ne!(
            address_from_seed(&seed),
            Address::from_public_key(&PublicKey::ED25519(seed))
        );
    }

    #[test]
    fn identity_protocol_vector() {
        use milon_crypto::encode_hex;
        let provider = [1; 32];
        let seed = derive_address_seed(&provider, "client-a", "alice");
        let audience = audience_hash("client-a");
        let key = PublicKey::ED25519([7; 32]);
        assert_eq!(
            encode_hex(&seed),
            "b0ac6f28a89400ff211b7bfac7886ebb1b646dcba2299a0f3c20d6d23c599e0a"
        );
        assert_eq!(
            encode_hex(&derive_keyless_address(&provider, "client-a", "alice").digest),
            "60adfcb0a3df9632b5ac6d5ace6fd5ef25cd1e19"
        );
        assert_eq!(
            encode_hex(&audience),
            "c9d0bcae81408ae4f11ac350922985007ea1c86e08244ecd1eced71f42b3971e"
        );
        assert_eq!(
            encode_hex(&derive_session_id(&provider, &seed, &key)),
            "680ccf1d715168013309b7a4da0d3a6ff525ea8ca5cd99919361b0674d61087b"
        );
        for (key, expected) in [
            (
                PublicKey::SECP256K1([7; 33].into()),
                "1f5c3c5e8d28c0d431965a7a890300e5456190d2651dce9d64ea569ca318ce1d",
            ),
            (
                key,
                "61cce4f13d074f26a090cf704c566d4e610af09488bb25942997c4655353cc17",
            ),
            (
                PublicKey::BLS12381([7; 48].into()),
                "52388f2bf68685db16faf5591495697c972a719cdcced4bcebfc47a96f24321c",
            ),
            (
                PublicKey::FN_DSA512([7; 897].into()),
                "a298e0222be2848a32860fbc17c07d658c380a36ad5cd829ce9a2e3515e4dc22",
            ),
        ] {
            assert_eq!(
                encode_hex(&ephemeral_commitment(&provider, &audience, &key, 1000)),
                expected
            );
        }
    }

    #[test]
    fn address_seed_is_deterministic() {
        let provider = [1u8; 32];
        let seed1 = derive_address_seed(&provider, "client-a", "alice");
        let seed2 = derive_address_seed(&provider, "client-a", "alice");
        assert_eq!(seed1, seed2);
        assert_ne!(seed1, derive_address_seed(&provider, "client-b", "alice"));
        assert_ne!(seed1, derive_address_seed(&provider, "client-a", "bob"));
        assert_ne!(seed1, derive_address_seed(&[2u8; 32], "client-a", "alice"));
    }

    #[test]
    fn session_id_derives_from_identity() {
        let seed = [9u8; 32];
        let pk = PublicKey::ED25519([7u8; 32]);
        let provider = [1u8; 32];
        assert_eq!(
            derive_session_id(&provider, &seed, &pk),
            derive_session_id(&provider, &seed, &pk)
        );
        assert_ne!(
            derive_session_id(&provider, &seed, &pk),
            derive_session_id(&provider, &[0u8; 32], &pk)
        );
    }

    #[test]
    fn ephemeral_commitment_is_deterministic() {
        let pk = PublicKey::ED25519([7u8; 32]);
        let provider = [1u8; 32];
        let audience = [3u8; 32];
        let c1 = ephemeral_commitment(&provider, &audience, &pk, 1_000_000);
        let c2 = ephemeral_commitment(&provider, &audience, &pk, 1_000_000);
        assert_eq!(c1, c2);
        // Changing the public key changes the commitment.
        let pk2 = PublicKey::ED25519([8u8; 32]);
        assert_ne!(
            c1,
            ephemeral_commitment(&provider, &audience, &pk2, 1_000_000)
        );
        // Changing the expiry time changes the commitment.
        assert_ne!(
            c1,
            ephemeral_commitment(&provider, &audience, &pk, 1_000_001)
        );
        assert_ne!(
            c1,
            ephemeral_commitment(&[2u8; 32], &audience, &pk, 1_000_000)
        );
        assert_ne!(
            c1,
            ephemeral_commitment(&provider, &[4u8; 32], &pk, 1_000_000)
        );
    }

    #[test]
    fn ephemeral_commitment_supports_multiple_key_types() {
        use milon_crypto::serde_fixed_bytes::Bytes;
        let ed = PublicKey::ED25519([7u8; 32]);
        let secp = PublicKey::SECP256K1(Bytes::from([0x02u8; 33]));
        let provider = [1u8; 32];
        // Different key types produce different commitments.
        assert_ne!(
            ephemeral_commitment(&provider, &[3u8; 32], &ed, 1000),
            ephemeral_commitment(&provider, &[3u8; 32], &secp, 1000)
        );
    }
}
