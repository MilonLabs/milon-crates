//! BIP44-style derivation paths and Milon account defaults.

use crate::error::{Result, WalletError};
use core::fmt;
use near_slip10::{BIP32Path, Curve};

const HARDENED: u32 = 1 << 31;

/// Provisional Milon SLIP-0044 coin type, subject to registration before launch.
pub const MILON_COIN_TYPE: u32 = 1111;

/// Final path component for classical Ed25519 accounts (`.../0'`).
pub const MILON_CLASSICAL_SUBPATH: u32 = 0;
/// Final path component for FN-DSA-512 accounts (`.../1'`).
pub const MILON_PQ_SUBPATH: u32 = 1;

/// A BIP32 derivation path such as `m/44'/1111'/0'/0'`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivationPath(Vec<u32>);

impl DerivationPath {
    /// Parses an absolute path rooted at `m`. Both `'` and `H` mark hardened indices.
    pub fn parse(s: &str) -> Result<Self> {
        if s == "m" || s == "m/" {
            return Ok(Self(Vec::new()));
        }
        let invalid = || WalletError::InvalidDerivationPath(s.to_owned());
        let components = s.strip_prefix("m/").ok_or_else(invalid)?;
        let indices = components
            .split('/')
            .map(|component| {
                let (digits, flag) = match component.strip_suffix(['\'', 'H']) {
                    Some(digits) => (digits, HARDENED),
                    None => (component, 0),
                };
                if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(invalid());
                }
                let index = digits.parse::<u32>().map_err(|_| invalid())?;
                if index >= HARDENED {
                    return Err(invalid());
                }
                Ok(index | flag)
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self(indices))
    }

    /// Builds the default classical account path `m/44'/{coin}'/{account}'/0'`.
    pub fn milon_classical(account: u32) -> Result<Self> {
        Self::milon_with_subpath(account, MILON_CLASSICAL_SUBPATH)
    }

    /// Builds the default post-quantum account path `m/44'/{coin}'/{account}'/1'`.
    pub fn milon_pq(account: u32) -> Result<Self> {
        Self::milon_with_subpath(account, MILON_PQ_SUBPATH)
    }

    fn milon_with_subpath(account: u32, subpath: u32) -> Result<Self> {
        if account >= HARDENED {
            return Err(WalletError::InvalidDerivationPath(format!(
                "m/44'/{MILON_COIN_TYPE}'/{account}'/{subpath}'"
            )));
        }
        Ok(Self(vec![
            44 | HARDENED,
            MILON_COIN_TYPE | HARDENED,
            account | HARDENED,
            subpath | HARDENED,
        ]))
    }

    /// Converts a hardened path for SLIP-0010 Ed25519 derivation.
    pub(crate) fn slip10_path(&self) -> Result<BIP32Path> {
        if self.0.iter().any(|&index| index < HARDENED) {
            return Err(WalletError::InvalidDerivationPath(self.to_string()));
        }
        Ok(BIP32Path::from(self.0.clone()))
    }

    /// Writes the FN-DSA v1 encoding, using `m/` for the root and `'` for hardened indices.
    pub(crate) fn write_fn_dsa_v1(&self, out: &mut impl fmt::Write) -> fmt::Result {
        out.write_str("m/")?;
        for (position, &index) in self.0.iter().enumerate() {
            if position != 0 {
                out.write_char('/')?;
            }
            write!(out, "{}", index & (HARDENED - 1))?;
            if index >= HARDENED {
                out.write_char('\'')?;
            }
        }
        Ok(())
    }
}

impl fmt::Display for DerivationPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_fn_dsa_v1(f)
    }
}

/// Curve used for classical SLIP-0010 derivation.
pub(crate) const SLIP10_CURVE: Curve = Curve::Ed25519;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_paths_display() {
        let classical = DerivationPath::milon_classical(0).unwrap();
        assert_eq!(classical.to_string(), "m/44'/1111'/0'/0'");

        let pq = DerivationPath::milon_pq(0).unwrap();
        assert_eq!(pq.to_string(), "m/44'/1111'/0'/1'");
    }

    #[test]
    fn default_paths_enforce_account_index_bounds() {
        for (build, subpath) in [
            (
                DerivationPath::milon_classical as fn(u32) -> Result<DerivationPath>,
                0,
            ),
            (DerivationPath::milon_pq, 1),
        ] {
            let max_path = format!("m/44'/1111'/2147483647'/{subpath}'");
            assert_eq!(
                build((1 << 31) - 1).unwrap(),
                DerivationPath::parse(&max_path).unwrap()
            );
            for account in [1 << 31, u32::MAX] {
                assert!(matches!(
                    build(account),
                    Err(WalletError::InvalidDerivationPath(_))
                ));
            }
        }
    }

    // Ed25519 root key from the near-slip10 test vector with a 16-byte seed.
    #[test]
    fn slip10_near_test_vector_m() {
        use near_slip10::derive_key_from_path;

        let seed = milon_crypto::decode_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let path = DerivationPath::parse("m").unwrap();
        let key = derive_key_from_path(&seed, SLIP10_CURVE, &path.slip10_path().unwrap()).unwrap();
        let expected_secret = milon_crypto::decode_hex(
            "2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7",
        )
        .unwrap();
        assert_eq!(key.key.as_slice(), expected_secret.as_slice());
    }

    #[test]
    fn rejects_malformed_absolute_paths() {
        for path in ["", "0'", "m//0'", "m/0'/", "m/m/0'", "m/2147483648'"] {
            assert!(DerivationPath::parse(path).is_err(), "{path:?}");
        }
    }

    #[test]
    fn accepts_root_and_normalizes_hardened_markers() {
        assert_eq!(
            DerivationPath::parse("m").unwrap(),
            DerivationPath::parse("m/").unwrap()
        );
        assert_eq!(
            DerivationPath::parse("m/000H/2147483647H")
                .unwrap()
                .to_string(),
            "m/0'/2147483647'"
        );
        assert!(DerivationPath::parse("m/0").unwrap().slip10_path().is_err());
    }
}
