//! Account and resource addresses. Public key addresses use the first 20 bytes of a domain-separated [`crate::hash32`] and exclude reserved app addresses.
//!
//! Human-readable Serde writes [`Address`] as Base58 and also accepts 40-digit hex when reading.

use crate::{
    PublicKey,
    error::{Error, Result},
    hash32,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Length of the raw address digest in bytes.
pub const ADDRESS_RAW_LEN: usize = 20;

/// Length of a hex address in digits, excluding the optional `0x` prefix.
pub const ADDRESS_HEX_LEN: usize = ADDRESS_RAW_LEN * 2;

const DIGEST_LEN: usize = ADDRESS_RAW_LEN;

/// Domain for deriving an address from a public key (MIP-4).
pub const PK_ADDRESS_DOMAIN: &[u8] = b"milon.address.pk.v1";

/// Retry domain for public key addresses that fall in the reserved range.
pub const PK_ADDRESS_RETRY_DOMAIN: &[u8] = b"milon.address.pk.retry.v1";

/// App ID for future third-party contracts. All addresses starting with `0xFF` are reserved.
pub const CONTRACT_APP_ID: u8 = u8::MAX;

/// Domain for MIP-4 `u64` seed addresses with layout `app_id || seed || checksum`.
pub const SEED_ADDRESS_DOMAIN: &[u8] = b"milon.seed-address.v3";

/// Domain for 32-byte seed addresses. The truncated hash does not embed a recoverable seed.
pub const SEED_ADDRESS_32_DOMAIN: &[u8] = b"milon.seed-address.v2";

/// A 20-byte account or resource address derived according to its constructor.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Address {
    /// Raw address bytes.
    pub digest: [u8; DIGEST_LEN],
}

impl Address {
    /// Deterministically derives an account address for which [`Self::is_app_reserved`] returns `false`.
    ///
    /// The first candidate uses the first 20 bytes of the original domain hash. If it is reserved,
    /// rehash under the retry domain with the original domain, key bytes, and a big-endian `u64` counter starting at one.
    /// Retries require no changes to the private key, public key, or mnemonic.
    #[inline]
    pub fn from_public_key(pk: &PublicKey) -> Self {
        Self::from_account_material(PK_ADDRESS_DOMAIN, pk.as_bytes())
    }

    /// Derive a non-reserved account address from domain-separated material.
    pub fn from_account_material(domain: &'static [u8], bytes: &[u8]) -> Self {
        Self::first_account_candidate(|counter| {
            let hash = if counter == 0 {
                hash32(domain, [bytes])
            } else {
                hash32(
                    PK_ADDRESS_RETRY_DOMAIN,
                    [domain, bytes, &counter.to_be_bytes()],
                )
            };
            Self {
                digest: hash[..DIGEST_LEN].try_into().expect("20 <= 32"),
            }
        })
    }

    /// Returns the first non-reserved candidate and panics if the counter is exhausted.
    fn first_account_candidate(mut candidate: impl FnMut(u64) -> Self) -> Self {
        for counter in 0..=u64::MAX {
            let address = candidate(counter);
            if !address.is_app_reserved() {
                return address;
            }
        }
        panic!("public key address retry counter exhausted")
    }

    /// Returns whether this address is reserved from ordinary account registration and external authentication.
    ///
    /// All addresses starting with `0xFF` and all valid app `u64` seed addresses are reserved,
    /// regardless of whether the app is registered or the seed has been used.
    /// This check neither grants app authorization nor restricts parsing, receiving funds, or querying balances.
    #[inline]
    pub fn is_app_reserved(self) -> bool {
        self.digest[0] == CONTRACT_APP_ID || self.app_seed().is_some()
    }

    /// Derives a runtime-internal app address from `(app_id, seed)`. It has no corresponding private key.
    ///
    /// The layout is `app_id || seed_be || checksum`, where the checksum is the first 11 bytes of the domain-separated hash of the app ID and seed.
    #[inline]
    pub fn from_app_seed(app_id: u8, seed: u64) -> Self {
        let app_id_bytes = [app_id];
        let seed_bytes = seed.to_be_bytes();
        let hash = hash32(SEED_ADDRESS_DOMAIN, [&app_id_bytes[..], &seed_bytes[..]]);
        let mut digest = [0u8; DIGEST_LEN];
        digest[0] = app_id;
        digest[1..9].copy_from_slice(&seed.to_be_bytes());
        digest[9..20].copy_from_slice(&hash[..11]);
        Self { digest }
    }

    /// Derives a truncated hash from an app ID and a 32-byte seed. The seed cannot be recovered from the address.
    /// The result can fall outside the range recognized by [`Self::is_app_reserved`].
    #[inline]
    pub fn from_app_seed_32(app_id: u8, seed: [u8; 32]) -> Self {
        let app_id_bytes = [app_id];
        let hash = hash32(SEED_ADDRESS_32_DOMAIN, [&app_id_bytes[..], &seed[..]]);
        Self {
            digest: hash[..DIGEST_LEN].try_into().expect("20 <= 32"),
        }
    }

    /// Returns `(app_id, seed)` only if the entire checksum matches the reconstructed `u64` seed layout.
    /// Public key addresses return `None`. Addresses derived from 32-byte seeds do not embed those seeds.
    /// An address starting with `0xFF` is reserved even when this method returns `None`.
    #[inline]
    pub fn app_seed(self) -> Option<(u8, u64)> {
        let app_id = self.digest[0];
        let seed = u64::from_be_bytes(self.digest[1..9].try_into().expect("8 bytes"));
        (self == Self::from_app_seed(app_id, seed)).then_some((app_id, seed))
    }

    /// Returns the raw 20-byte digest.
    #[inline]
    pub fn to_bytes(self) -> [u8; ADDRESS_RAW_LEN] {
        self.digest
    }

    /// Parses an address from a slice of [`ADDRESS_RAW_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidAddress`] if the length differs from [`ADDRESS_RAW_LEN`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != ADDRESS_RAW_LEN {
            return Err(Error::InvalidAddress);
        }
        Ok(Self {
            digest: bytes.try_into().map_err(|_| Error::InvalidAddress)?,
        })
    }

    /// Encodes the address as [`ADDRESS_HEX_LEN`] lowercase hex digits without a `0x` prefix.
    #[inline]
    pub fn to_hex(self) -> String {
        faster_hex::hex_string(&self.digest)
    }

    /// Parses a hex address with an optional `0x` or `0X` prefix.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid length or invalid hex digits.
    pub fn from_hex(s: &str) -> Result<Self> {
        let s = s.trim();
        let hex = s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s);
        if hex.len() != ADDRESS_HEX_LEN {
            return Err(Error::InvalidAddress);
        }
        if !faster_hex::hex_check(hex.as_bytes()) {
            return Err(Error::InvalidAddress);
        }
        let mut raw = [0u8; ADDRESS_RAW_LEN];
        faster_hex::hex_decode(hex.as_bytes(), &mut raw)?;
        Self::from_bytes(&raw)
    }

    /// Encodes the 20-byte address using the Bitcoin Base58 alphabet ([`bs58`]).
    #[inline]
    pub fn to_bs58(self) -> String {
        bs58::encode(self.to_bytes()).into_string()
    }

    /// Decodes an address produced by [`Address::to_bs58`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidAddress`] for invalid Base58 or an incorrect decoded length.
    pub fn from_bs58(s: &str) -> Result<Self> {
        let raw = bs58::decode(s.trim())
            .into_vec()
            .map_err(|_| Error::InvalidAddress)?;
        Self::from_bytes(&raw)
    }

    /// Tries hex first for fixed-width hex input and Base58 first otherwise, then tries the other format on failure.
    pub fn from_str_relaxed(s: &str) -> Result<Self> {
        let t = s.trim();
        let hex_body = t
            .strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .unwrap_or(t);
        let try_hex_first =
            hex_body.len() == ADDRESS_HEX_LEN && faster_hex::hex_check(hex_body.as_bytes());

        if try_hex_first {
            Self::from_hex(t).or_else(|_| Self::from_bs58(t))
        } else {
            Self::from_bs58(t).or_else(|_| Self::from_hex(t))
        }
    }
}

impl Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&self.to_bs58())
        } else {
            self.to_bytes().serialize(s)
        }
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        if d.is_human_readable() {
            let text = String::deserialize(d)?;
            Self::from_str_relaxed(&text).map_err(serde::de::Error::custom)
        } else {
            let raw = <[u8; ADDRESS_RAW_LEN]>::deserialize(d)?;
            Self::from_bytes(&raw).map_err(serde::de::Error::custom)
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_bs58())
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_space_includes_ff_without_a_valid_seed_checksum() {
        let mut address = Address::from_app_seed(CONTRACT_APP_ID, 1);
        address.digest[19] ^= 1;
        assert!(address.app_seed().is_none());
        assert!(address.is_app_reserved());
        assert_eq!(Address::from_bytes(&address.to_bytes()).unwrap(), address);
        assert_eq!(Address::from_bs58(&address.to_bs58()).unwrap(), address);
    }

    #[test]
    fn seed_reservation_checks_the_entire_checksum_for_every_app() {
        for app_id in 0..=u8::MAX {
            for seed in [0, 1, u64::MAX] {
                let address = Address::from_app_seed(app_id, seed);
                assert_eq!(address.app_seed(), Some((app_id, seed)));
                assert!(address.is_app_reserved());
                for index in 9..ADDRESS_RAW_LEN {
                    let mut corrupted = address;
                    corrupted.digest[index] ^= 1;
                    assert!(corrupted.app_seed().is_none());
                    assert_eq!(corrupted.is_app_reserved(), app_id == CONTRACT_APP_ID);
                }
            }
        }
        assert!(!Address::default().is_app_reserved());
    }

    #[test]
    fn candidate_selection_retries_both_reserved_kinds() {
        let reserved = [
            Address {
                digest: [0xFF; ADDRESS_RAW_LEN],
            },
            Address::from_app_seed(2, 1),
            Address::from_app_seed(254, u64::MAX),
        ];
        let ordinary = Address::default();
        let mut counters = Vec::new();
        let address = Address::first_account_candidate(|counter| {
            counters.push(counter);
            reserved.get(counter as usize).copied().unwrap_or(ordinary)
        });
        assert_eq!(counters, vec![0, 1, 2, 3]);
        assert_eq!(address, ordinary);
    }

    #[test]
    fn public_key_retry_uses_the_original_domain_and_big_endian_counter() {
        // Find a deterministic input in each domain that exercises the 0xFF retry path.
        for domain in [PK_ADDRESS_DOMAIN, b"test.account"] {
            let bytes = (0u64..10_000)
                .map(|n| {
                    let mut bytes = [0u8; 32];
                    bytes[..8].copy_from_slice(&n.to_be_bytes());
                    bytes
                })
                .find(|bytes| hash32(domain, [&bytes[..]])[0] == CONTRACT_APP_ID)
                .expect("fixture contains a reserved first candidate");
            let address = Address::from_account_material(domain, &bytes);
            assert!(!address.is_app_reserved());
            assert_eq!(address, Address::from_account_material(domain, &bytes));
            let hash = hash32(
                PK_ADDRESS_RETRY_DOMAIN,
                [domain, &bytes[..], &1u64.to_be_bytes()],
            );
            let expected = Address {
                digest: hash[..DIGEST_LEN].try_into().unwrap(),
            };
            assert!(!expected.is_app_reserved());
            assert_eq!(address, expected);
        }
    }

    #[test]
    fn all_public_key_types_derive_only_ordinary_addresses() {
        let sk = crate::secretkey::SecretKey::from_bytes(&[7u8; 32]).unwrap();
        let pq = crate::secretkey::SecretKey::new_fn_dsa512();
        for pk in [
            sk.ed25519_public(),
            sk.secp256k1_public().unwrap(),
            sk.bls12381_public(),
            pq.fn_dsa512_public().unwrap(),
        ] {
            let address = Address::from_public_key(&pk);
            assert!(!address.is_app_reserved());
            assert_eq!(address, Address::from_public_key(&pk));
        }
    }

    #[test]
    fn main_address_roundtrip() {
        let pk = PublicKey::ED25519([7u8; 32]);
        let a = Address::from_public_key(&pk);
        assert_eq!(a, Address::from_hex(&a.to_hex()).unwrap());
        assert_eq!(a, Address::from_bs58(&a.to_bs58()).unwrap());
        assert_eq!(a, Address::from_str_relaxed(&a.to_hex()).unwrap());
    }

    #[test]
    fn secp_and_fn_dsa_addresses_differ_from_ed25519() {
        let ed = PublicKey::ED25519([7u8; 32]);
        let secp = PublicKey::SECP256K1(crate::serde_fixed_bytes::Bytes::from([2u8; 33]));
        let a_ed = Address::from_public_key(&ed);
        let a_secp = Address::from_public_key(&secp);
        assert_ne!(a_ed, a_secp);
        assert_eq!(a_ed, Address::from_public_key(&ed));
    }

    #[test]
    fn from_public_key_fn_dsa512() {
        let sk = crate::secretkey::SecretKey::new_fn_dsa512();
        let pk = sk.fn_dsa512_public().unwrap();
        let a = Address::from_public_key(&pk);
        assert_eq!(a, Address::from_bytes(&a.to_bytes()).unwrap());
    }

    #[test]
    fn from_app_seed_is_deterministic_and_scoped_by_app_id() {
        let a1 = Address::from_app_seed(255, 1);
        let a2 = Address::from_app_seed(255, 1);
        let a3 = Address::from_app_seed(255, 2);
        let a4 = Address::from_app_seed(2, 1);
        assert_eq!(a1, a2);
        assert_ne!(a1, a3);
        assert_ne!(a1, a4);
        assert_eq!(a1.app_seed(), Some((255, 1)));
        assert_eq!(a4.app_seed(), Some((2, 1)));
        assert_eq!(
            Address::from_public_key(&PublicKey::ED25519([7u8; 32])).app_seed(),
            None
        );
    }

    #[test]
    fn serde_human_readable_accepts_hex() {
        let zeros = Address::default();
        let hex = zeros.to_hex();
        let parsed: Address = serde_json::from_str(&format!("\"{hex}\"")).unwrap();
        assert_eq!(parsed, zeros);
    }

    #[test]
    fn serde_json_address_uses_bs58() {
        let pk = PublicKey::ED25519([7u8; 32]);
        let a = Address::from_public_key(&pk);
        let json = serde_json::to_string(&a).unwrap();
        let inner = json.trim_matches('"');
        assert!(
            bs58::decode(inner).into_vec().map(|v| v.len()) == Ok(20),
            "JSON string should decode to 20 bytes: {json}"
        );
        let b: Address = serde_json::from_str(&json).unwrap();
        assert_eq!(a, b);
    }
}
