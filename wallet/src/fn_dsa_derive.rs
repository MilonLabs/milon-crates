//! Deterministic FN-DSA-512 key generation from BIP39 seeds.

use crate::{error::Result, hd::DerivationPath};
use core::num::NonZeroU32;
use hkdf::Hkdf;
use milon_crypto::fn_dsa::{SecretKeyBytesFnDsa512, keygen512_with_rng};
use rand_core::{CryptoRng, Error as RngError, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

const FN_DSA_HKDF_IKM_PREFIX: &str = "Milon-fn-dsa512-v1";

/// FN-DSA v1 key generation requests a single 32-byte seed.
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

fn hkdf_fn_dsa_entropy(seed: &[u8; 64], path: &DerivationPath) -> Result<Zeroizing<[u8; 32]>> {
    let mut ikm = String::from(FN_DSA_HKDF_IKM_PREFIX);
    path.write_fn_dsa_v1(&mut ikm)
        .expect("writing to a String cannot fail");
    let hk = Hkdf::<Sha256>::new(Some(&seed[..32]), ikm.as_bytes());
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&[], &mut okm[..])
        .map_err(|_| milon_crypto::error::Error::InvalidSecretKey)?;
    Ok(okm)
}

/// Derives the FN-DSA-512 signing key bytes from a BIP39 seed and path.
pub fn keygen512_deterministic(
    seed: &[u8; 64],
    path: &DerivationPath,
) -> Result<SecretKeyBytesFnDsa512> {
    let entropy = hkdf_fn_dsa_entropy(seed, path)?;
    let (sign_key, _) = keygen512_with_rng(&mut SeedRng(Some(entropy)));
    Ok(sign_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_rng_accepts_exactly_one_32_byte_read() {
        let mut rng = SeedRng(Some(Zeroizing::new([42; 32])));
        assert!(rng.try_fill_bytes(&mut [0; 31]).is_err());
        assert!(rng.try_fill_bytes(&mut [0; 33]).is_err());
        let mut output = [0; 32];
        rng.try_fill_bytes(&mut output).unwrap();
        assert_eq!(output, [42; 32]);
        assert!(rng.try_fill_bytes(&mut output).is_err());
    }
}
