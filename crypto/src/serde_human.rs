//! Human-readable serializers use text. Binary serializers use a Serde enum with fixed-size byte payloads.
//!
//! [`crate::human_binary_enum!`] defines a multi-algorithm enum and its Serde implementations together.

/// Defines an enum and implements `Serialize` and `Deserialize` for human-readable and binary formats.
///
/// `human_to` names the formatting method (such as `to_bs58`), and `human_from` is the path to the text parser.
#[macro_export]
macro_rules! human_binary_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $( $(#[$var_meta:meta])* $variant:ident($ty:ty) , )*
        }
        human_to = $human_to:ident,
        human_from = $human_from:path,
    ) => {
        $(#[$meta])*
        #[allow(clippy::large_enum_variant)]
        $vis enum $name {
            $( $(#[$var_meta])* $variant($ty), )*
        }

        // Serde reads the enum name and variant indices from the declaration.
        // Both wire enums use the public type's name and variant order.
        mod __wire_ref {
            use super::*;

            #[derive(serde::Serialize)]
            #[allow(non_camel_case_types)]
            pub(super) enum $name<'a> {
                $( $variant(&'a $ty), )*
            }

            impl<'a> From<&'a super::$name> for $name<'a> {
                fn from(v: &'a super::$name) -> Self {
                    match v {
                        $( super::$name::$variant(b) => Self::$variant(b), )*
                    }
                }
            }
        }

        mod __wire {
            use super::*;

            #[derive(serde::Deserialize)]
            #[allow(non_camel_case_types, clippy::large_enum_variant)]
            pub(super) enum $name {
                $( $variant($ty), )*
            }

            impl From<$name> for super::$name {
                fn from(v: $name) -> Self {
                    match v {
                        $( $name::$variant(b) => Self::$variant(b), )*
                    }
                }
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(
                &self,
                s: S,
            ) -> ::core::result::Result<S::Ok, S::Error> {
                if s.is_human_readable() {
                    s.serialize_str(&self.$human_to())
                } else {
                    serde::Serialize::serialize(&__wire_ref::$name::from(self), s)
                }
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(
                d: D,
            ) -> ::core::result::Result<Self, D::Error> {
                if d.is_human_readable() {
                    let text = <String as serde::Deserialize>::deserialize(d)?;
                    $human_from(&text).map_err(serde::de::Error::custom)
                } else {
                    <__wire::$name as serde::Deserialize>::deserialize(d).map(Into::into)
                }
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use crate::{PublicKey, serde_fixed_bytes::Bytes, signature::Signature};
    use ciborium::value::Value;
    use serde::{Serialize, de::DeserializeOwned};
    use std::fmt::Debug;

    #[test]
    fn borrowed_serialization_preserves_binary_enum_layout() {
        assert_enum_layout(PublicKey::ED25519([42; 32]), "ED25519", 1, &[42; 32]);
        assert_enum_layout(
            Signature::BLS12381(Bytes::from([17; 96])),
            "BLS12381",
            2,
            &[17; 96],
        );
    }

    fn assert_enum_layout<T: Serialize + DeserializeOwned + Debug + PartialEq>(
        value: T,
        variant: &str,
        index: u8,
        bytes: &[u8],
    ) {
        let mut cbor = Vec::new();
        ciborium::into_writer(&value, &mut cbor).unwrap();
        let decoded: T = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(decoded, value);
        let shape: Value = ciborium::from_reader(cbor.as_slice()).unwrap();
        let payload = Value::Array(bytes.iter().map(|&byte| Value::from(byte)).collect());
        assert_eq!(
            shape,
            Value::Map(vec![(Value::Text(variant.into()), payload)])
        );

        let encoded = postcard::to_allocvec(&value).unwrap();
        let (tag, payload) = encoded.split_first().unwrap();
        assert_eq!(*tag, index);
        assert_eq!(payload, bytes);
        assert_eq!(postcard::from_bytes::<T>(&encoded).unwrap(), value);
    }
}
