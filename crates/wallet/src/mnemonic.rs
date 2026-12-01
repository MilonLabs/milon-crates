//! BIP39 mnemonic generation, phrase parsing, and PBKDF2 seed derivation.

use crate::error::Result;
use bip39::{Language, Mnemonic as Bip39Mnemonic};
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

/// Supported BIP39 phrase lengths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordCount {
    /// 12 words from 128 bits of entropy.
    Words12,
    /// 15 words from 160 bits of entropy.
    Words15,
    /// 18 words from 192 bits of entropy.
    Words18,
    /// 21 words from 224 bits of entropy.
    Words21,
    /// 24 words from 256 bits of entropy, the default for new Milon wallets.
    Words24,
}

impl WordCount {
    /// New wallets default to 24 words (256 bits of entropy).
    pub const DEFAULT: Self = Self::Words24;

    fn entropy_byte_len(self) -> usize {
        match self {
            Self::Words12 => 16,
            Self::Words15 => 20,
            Self::Words18 => 24,
            Self::Words21 => 28,
            Self::Words24 => 32,
        }
    }
}

/// A Milon wallet mnemonic using the English BIP39 word list.
#[derive(Clone)]
pub struct Mnemonic {
    inner: Bip39Mnemonic,
}

impl Mnemonic {
    /// Generates a 24-word mnemonic using [`WordCount::DEFAULT`].
    pub fn generate_default() -> Result<Self> {
        Self::generate(WordCount::DEFAULT)
    }

    /// Generates a mnemonic of the requested length.
    pub fn generate(count: WordCount) -> Result<Self> {
        let mut buffer = Zeroizing::new([0u8; 32]);
        let entropy = &mut buffer[..count.entropy_byte_len()];
        SysRng
            .try_fill_bytes(entropy)
            .map_err(crate::error::WalletError::EntropyUnavailable)?;
        let inner = Bip39Mnemonic::from_entropy_in(Language::English, entropy)?;
        Ok(Self { inner })
    }

    /// Parses a space-separated phrase and infers its word count.
    pub fn from_phrase(phrase: &str) -> Result<Self> {
        let inner = Bip39Mnemonic::parse_in_normalized(Language::English, phrase)?;
        Ok(Self { inner })
    }

    /// Exports the plaintext phrase. The caller is responsible for protecting the returned string.
    pub fn phrase(&self) -> String {
        self.inner.to_string()
    }

    /// Derives a 64-byte BIP39 seed with PBKDF2. The seed can be reused for batch derivation.
    /// Wrap the returned seed in [`Zeroizing`] to clear it on drop.
    pub fn to_seed(&self, passphrase: &str) -> [u8; 64] {
        self.inner.to_seed(passphrase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // BIP39 test vector with entropy bytes 0x7f and passphrase TREZOR.
    #[test]
    fn bip39_vector_12_words_seed_trezor_passphrase() {
        let phrase = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        let mnemonic = Mnemonic::from_phrase(phrase).unwrap();
        let seed = mnemonic.to_seed("TREZOR");
        let expected = milon_crypto::decode_hex(
            "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
        )
        .unwrap();
        assert_eq!(seed.as_slice(), expected.as_slice());
    }

    #[test]
    fn to_seed_empty_passphrase_deterministic() {
        let phrase = "legal winner thank year wave sausage worth useful legal winner thank yellow";
        let m = Mnemonic::from_phrase(phrase).unwrap();
        assert_eq!(m.to_seed(""), m.to_seed(""));
    }

    #[test]
    fn generate_default_is_24_words() {
        let m = Mnemonic::generate_default().unwrap();
        assert_eq!(m.phrase().split_whitespace().count(), 24);
    }

    #[test]
    fn generated_phrases_round_trip_at_every_supported_length() {
        for (count, words) in [
            (WordCount::Words12, 12),
            (WordCount::Words15, 15),
            (WordCount::Words18, 18),
            (WordCount::Words21, 21),
            (WordCount::Words24, 24),
        ] {
            let mnemonic = Mnemonic::generate(count).unwrap();
            let phrase = Zeroizing::new(mnemonic.phrase());
            assert_eq!(phrase.split_whitespace().count(), words);
            let restored = Mnemonic::from_phrase(&phrase).unwrap();
            assert!(mnemonic.to_seed("") == restored.to_seed(""));
        }
    }

    #[test]
    fn rejects_valid_words_with_an_invalid_checksum() {
        let phrase = ["abandon"; 12].join(" ");
        assert!(matches!(
            Mnemonic::from_phrase(&phrase),
            Err(crate::WalletError::InvalidMnemonic)
        ));
    }

    #[test]
    fn invalid_phrase_rejected() {
        assert!(Mnemonic::from_phrase("not a valid mnemonic phrase at all").is_err());
    }
}
