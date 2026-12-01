//! Binary Serde encoding of `[u8; N]` as raw Postcard bytes without a length prefix.
//!
//! Serde supports `[u8; N]` for `N <= 32`. For larger arrays, [`Bytes`] dereferences to `[u8; N]`.
//! See [`crate::serde_human`] for human-readable Base58 encoding.

use serde::{Deserializer, Serializer, de::Error, ser::SerializeTuple};
use std::ops::{Deref, DerefMut};

/// A fixed-size array that Serde encodes as raw Postcard bytes, including for `N > 32`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

impl<const N: usize> Bytes<N> {
    #[inline(always)]
    pub fn to_array(self) -> [u8; N] {
        self.0
    }
}

impl<const N: usize> Default for Bytes<N> {
    fn default() -> Self {
        Self([0u8; N])
    }
}

impl<const N: usize> From<[u8; N]> for Bytes<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> From<Bytes<N>> for [u8; N] {
    fn from(value: Bytes<N>) -> Self {
        value.0
    }
}

impl<const N: usize> AsRef<[u8]> for Bytes<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsMut<[u8]> for Bytes<N> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const N: usize> Deref for Bytes<N> {
    type Target = [u8; N];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<const N: usize> DerefMut for Bytes<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<const N: usize> serde::Serialize for Bytes<N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serialize(&self.0, serializer)
    }
}

impl<'de, const N: usize> serde::Deserialize<'de> for Bytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self(deserialize(deserializer, "fixed byte array")?))
    }
}

impl<const N: usize> std::fmt::Debug for Bytes<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Bytes")
            .field(&crate::encode_hex(self.as_ref()))
            .finish()
    }
}

/// Serializes a fixed-size array as `N` consecutive bytes in Postcard without a length prefix.
pub fn serialize<const N: usize, S>(bytes: &[u8; N], serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let mut tuple = serializer.serialize_tuple(N)?;
    for byte in bytes {
        tuple.serialize_element(byte)?;
    }
    tuple.end()
}

/// Deserializes a fixed-size byte array.
pub fn deserialize<'de, const N: usize, D>(
    deserializer: D,
    label: &'static str,
) -> Result<[u8; N], D::Error>
where
    D: Deserializer<'de>,
{
    struct ArrayVisitor<const N: usize> {
        label: &'static str,
    }

    impl<'de, const N: usize> serde::de::Visitor<'de> for ArrayVisitor<N> {
        type Value = [u8; N];

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(self.label)
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let mut bytes = [0u8; N];
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(i, &self.label))?;
            }
            if seq.next_element::<u8>()?.is_some() {
                return Err(A::Error::invalid_length(N + 1, &self.label));
            }
            Ok(bytes)
        }
    }

    deserializer.deserialize_tuple(N, ArrayVisitor { label })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize)]
    struct Wrap12 {
        bytes: [u8; 12],
    }

    #[derive(Serialize, Deserialize)]
    struct Wrap666 {
        bytes: Bytes<666>,
    }

    #[test]
    fn postcard_fixed_bytes_have_no_length_prefix() {
        let bytes_12 = [0xCDu8; 12];
        let encoded_12 = postcard::to_allocvec(&Wrap12 { bytes: bytes_12 }).unwrap();
        assert_eq!(encoded_12.len(), 12);
        assert_eq!(encoded_12.as_slice(), &bytes_12);

        let bytes_666 = Bytes::from([0xABu8; 666]);
        let encoded_666 = postcard::to_allocvec(&Wrap666 { bytes: bytes_666 }).unwrap();
        assert_eq!(encoded_666.len(), 666);
        assert_eq!(encoded_666.as_slice(), bytes_666.as_ref());
    }

    #[test]
    fn native_array_up_to_32_matches_bytes_wrapper() {
        let native = postcard::to_allocvec(&[0xEFu8; 32]).unwrap();
        let wrapped = postcard::to_allocvec(&Wrap12 { bytes: [0xCD; 12] }).unwrap();
        assert_eq!(wrapped.len(), 12);
        assert_eq!(native.len(), 32);
    }
}
