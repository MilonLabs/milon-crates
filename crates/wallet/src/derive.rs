//! Derive a [`SecretKey`] from a mnemonic seed.

use crate::{
    error::Result,
    fn_dsa_derive,
    hd::{DerivationPath, SLIP10_CURVE},
    mnemonic::Mnemonic,
};
use milon_crypto::secretkey::SecretKey;
use near_slip10::derive_key_from_path;
use zeroize::{Zeroize, Zeroizing};

/// Derives a 32-byte [`SecretKey::Classical`] from a 64-byte BIP39 seed and a hardened SLIP-0010 path.
pub fn derive_classical_sk(seed: &[u8; 64], path: &DerivationPath) -> Result<SecretKey> {
    let mut derived = derive_key_from_path(seed, SLIP10_CURVE, &path.slip10_path()?)?;
    let key = SecretKey::Classical(derived.key);
    derived.key.zeroize();
    derived.chain_code.zeroize();
    Ok(key)
}

/// Deterministically derives a [`SecretKey::FnDsa512`] from a seed and path.
pub fn derive_fn_dsa512_sk(seed: &[u8; 64], path: &DerivationPath) -> Result<SecretKey> {
    let sign_key = fn_dsa_derive::keygen512_deterministic(seed, path)?;
    Ok(SecretKey::FnDsa512(sign_key))
}

/// Mnemonic-based key derivation for Milon wallets.
pub struct Wallet;

impl Wallet {
    /// Derives a classical Ed25519 key from a mnemonic, passphrase, and hardened path.
    pub fn derive_classical(
        mnemonic: &Mnemonic,
        passphrase: &str,
        path: &DerivationPath,
    ) -> Result<SecretKey> {
        let seed = Zeroizing::new(mnemonic.to_seed(passphrase));
        derive_classical_sk(&seed, path)
    }

    /// Derives an FN-DSA-512 key from a mnemonic, passphrase, and path.
    pub fn derive_fn_dsa512(
        mnemonic: &Mnemonic,
        passphrase: &str,
        path: &DerivationPath,
    ) -> Result<SecretKey> {
        let seed = Zeroizing::new(mnemonic.to_seed(passphrase));
        derive_fn_dsa512_sk(&seed, path)
    }

    /// Derives the FN-DSA-512 key for `account` using [`DerivationPath::milon_pq`].
    pub fn derive_fn_dsa512_default_account(
        mnemonic: &Mnemonic,
        passphrase: &str,
        account: u32,
    ) -> Result<SecretKey> {
        let path = DerivationPath::milon_pq(account)?;
        Self::derive_fn_dsa512(mnemonic, passphrase, &path)
    }

    /// Derives the Ed25519 key for `account` using [`DerivationPath::milon_classical`].
    pub fn derive_classical_default_account(
        mnemonic: &Mnemonic,
        passphrase: &str,
        account: u32,
    ) -> Result<SecretKey> {
        let path = DerivationPath::milon_classical(account)?;
        Self::derive_classical(mnemonic, passphrase, &path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hd::DerivationPath, mnemonic::Mnemonic};
    use milon_crypto::Address;
    use sha2::{Digest, Sha256};

    const BIP39_TEST_PHRASE: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";

    #[test]
    fn classical_phrase_to_address_stable() {
        let mnemonic = Mnemonic::from_phrase(BIP39_TEST_PHRASE).unwrap();
        let sk = Wallet::derive_classical_default_account(&mnemonic, "", 0).unwrap();
        let pk = sk.ed25519_public();
        let addr = Address::from_public_key(&pk);
        assert_eq!(
            pk.to_hex(),
            "ab9a4a6559672bf7f03be9beaa192f22ffe73ee3209cf6794db32e39f40e94e9"
        );
        assert_eq!(addr.to_hex(), "f6b599875b0ac085de3402080771fc86fa86ed28");
        assert!(pk.to_ed25519().is_ok());
    }

    #[test]
    fn fn_dsa512_phrase_to_address_stable() {
        let mnemonic = Mnemonic::from_phrase(BIP39_TEST_PHRASE).unwrap();
        let seed = Zeroizing::new(mnemonic.to_seed("TREZOR"));
        for (path, expected_pubkey_sha256, expected_address) in [
            (
                DerivationPath::milon_pq(0).unwrap(),
                "514eeb03a18eb05499aa4bdc49ab63163b8ab8e23f7b8cce4d1cd0f855988014",
                "c246896324ccad24fd3bb97f6fa93fe0e81700af",
            ),
            (
                DerivationPath::parse("m").unwrap(),
                "4825dcd166dca5a54711f1d48fadc1babe82db7fc5455e8ee6a038cc3125c728",
                "265b65036352ea1a7ce21a0b71c13c8964508e49",
            ),
            (
                DerivationPath::parse("m/0").unwrap(),
                "28832520da7121e0931116d542a5be83ba4711ed5a63eb0986a0e377c5905b94",
                "a266bd6771dc28196e35cd8ec944348aa125ef5f",
            ),
        ] {
            let key = derive_fn_dsa512_sk(&seed, &path).unwrap();
            let public_key = key.fn_dsa512_public().unwrap();
            let digest = Sha256::digest(public_key.as_bytes());
            let expected = milon_crypto::decode_hex(expected_pubkey_sha256).unwrap();
            assert_eq!(&digest[..], expected.as_slice(), "{path}");
            assert_eq!(
                Address::from_public_key(&public_key).to_hex(),
                expected_address,
                "{path}"
            );
        }
    }

    #[test]
    fn different_account_index_different_classical_keys() {
        let mnemonic = Mnemonic::generate_default().unwrap();
        let sk0 = Wallet::derive_classical_default_account(&mnemonic, "", 0).unwrap();
        let sk1 = Wallet::derive_classical_default_account(&mnemonic, "", 1).unwrap();
        assert_ne!(
            sk0.classical_bytes().unwrap(),
            sk1.classical_bytes().unwrap()
        );
    }

    #[test]
    fn fn_dsa512_deterministic_and_signs() {
        let mnemonic = Mnemonic::generate_default().unwrap();
        let path = DerivationPath::milon_pq(0).unwrap();
        let sk1 = Wallet::derive_fn_dsa512(&mnemonic, "pw", &path).unwrap();
        let sk2 = Wallet::derive_fn_dsa512(&mnemonic, "pw", &path).unwrap();
        assert_eq!(sk1.as_bytes(), sk2.as_bytes());

        let pk = sk1.fn_dsa512_public().unwrap();
        let msg = b"milon-wallet-test";
        let sig = sk1.sign_fn_dsa512(msg).unwrap();
        sig.verify(msg, &pk).unwrap();
        let address = Address::from_public_key(&pk);
        assert!(!address.is_app_reserved());
        assert_eq!(
            address,
            Address::from_public_key(&sk2.fn_dsa512_public().unwrap())
        );
    }

    #[test]
    fn pq_and_classical_paths_differ() {
        let mnemonic = Mnemonic::generate_default().unwrap();
        let classical = Wallet::derive_classical_default_account(&mnemonic, "", 0).unwrap();
        let pq = Wallet::derive_fn_dsa512_default_account(&mnemonic, "", 0).unwrap();
        assert!(classical.classical_bytes().is_ok());
        assert!(pq.fn_dsa512_bytes().is_ok());
    }
}
