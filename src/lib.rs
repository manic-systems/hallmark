#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![expect(
  clippy::doc_include_without_cfg,
  reason = "missing_docs needs the crate doc in non-rustdoc builds too"
)]
#![doc = include_str!("../README.md")]

#[cfg(feature = "serde")]
macro_rules! impl_str_serde {
  ($ty:ty, $expecting:literal, | $s:ident, $ser:ident | $body:expr) => {
    const _: () = {
      use serde::{
        Deserialize,
        Deserializer,
        Serialize,
        Serializer,
      };

      use crate::serde_str;

      impl Serialize for $ty {
        fn serialize<S: Serializer>(&self, $ser: S) -> Result<S::Ok, S::Error> {
          let $s = self;
          $body
        }
      }

      impl<'de> Deserialize<'de> for $ty {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
          serde_str::deserialize(deserializer, $expecting)
        }
      }
    };
  };
  ($ty:ty, $expecting:literal) => {
    impl_str_serde!($ty, $expecting, |s, ser| ser.collect_str(s));
  };
  ($ty:ty, $expecting:literal,as_str) => {
    impl_str_serde!($ty, $expecting, |s, ser| ser.serialize_str(s.as_str()));
  };
}

#[cfg(feature = "store_path")] pub mod nixbase32;

#[cfg(feature = "store_path")] pub mod base64;

#[cfg(feature = "store_path")] pub mod hash;

#[cfg(feature = "store_path")] pub mod store_path;

#[cfg(feature = "derivation")] pub mod derivation;

#[cfg(feature = "narinfo")] pub mod narinfo;

#[cfg(feature = "fingerprint")] pub mod fingerprint;

#[cfg(feature = "sign")] pub mod sign;

#[cfg(feature = "nar")] pub mod nar;

#[cfg(feature = "serde")]
mod serde_str {
  use std::{
    fmt,
    marker::PhantomData,
    str::FromStr,
  };

  use serde::{
    Deserializer,
    de::{
      Error,
      Visitor,
    },
  };

  pub fn deserialize<'de, T, D>(deserializer: D, expecting: &'static str) -> Result<T, D::Error>
  where
    T: FromStr,
    T::Err: fmt::Display,
    D: Deserializer<'de>,
  {
    struct StrVisitor<T>(&'static str, PhantomData<T>);

    impl<T> Visitor<'_> for StrVisitor<T>
    where
      T: FromStr,
      T::Err: fmt::Display,
    {
      type Value = T;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
      }

      fn visit_str<E: Error>(self, value: &str) -> Result<Self::Value, E> {
        value.parse().map_err(E::custom)
      }
    }

    deserializer.deserialize_str(StrVisitor(expecting, PhantomData))
  }
}
