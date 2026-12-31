//! Content hashes in every encoding Nix accepts: `<algo>:<hex>`,
//! `<algo>:<nixbase32>`, `<algo>:<base64>`, and SRI `<algo>-<base64>`.

use std::{
  fmt,
  str::FromStr,
};

use flub::Error;
use hmac_sha256::Hash as Sha256;

use crate::{
  base64,
  nixbase32,
};

/// A hash algorithm Nix supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
  /// SHA-1.
  Sha1,
  /// SHA-256, the algorithm of every NAR hash.
  Sha256,
  /// SHA-512.
  Sha512,
}

impl Algorithm {
  /// The digest length in bytes.
  #[must_use]
  pub const fn digest_len(self) -> usize {
    match self {
      Self::Sha1 => 20,
      Self::Sha256 => 32,
      Self::Sha512 => 64,
    }
  }

  /// The lowercase name Nix uses as a hash prefix.
  #[must_use]
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Sha1 => "sha1",
      Self::Sha256 => "sha256",
      Self::Sha512 => "sha512",
    }
  }
}

impl FromStr for Algorithm {
  type Err = ParseHashError;

  fn from_str(name: &str) -> Result<Self, Self::Err> {
    match name {
      "sha1" => Ok(Self::Sha1),
      "sha256" => Ok(Self::Sha256),
      "sha512" => Ok(Self::Sha512),
      _ => Err(ParseHashError::UnknownAlgorithm(name.to_owned())),
    }
  }
}

impl fmt::Display for Algorithm {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

#[cfg(feature = "serde")]
impl_str_serde!(Algorithm, "a Nix hash algorithm", as_str);

/// Why a hash string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ParseHashError {
  /// Neither a `:` nor an SRI `-` separates the algorithm from the digest.
  #[error("hash {0:?} has no algorithm prefix")]
  MissingAlgorithm(String),
  /// The algorithm prefix is not one Nix supports.
  #[error("unknown hash algorithm {0:?}")]
  UnknownAlgorithm(String),
  /// The digest has a hex length but is not valid hex.
  #[error("invalid hex digest")]
  Hex,
  /// The digest has a nixbase32 length but is not valid nixbase32.
  #[error("invalid nixbase32 digest")]
  Nixbase32(#[source] nixbase32::DecodeError),
  /// The digest is not valid base64.
  #[error("invalid base64 digest")]
  Base64(#[source] base64::DecodeError),
  /// The decoded digest has the wrong length for its algorithm.
  #[error("{algorithm} digest has {got} bytes, want {}", .algorithm.digest_len())]
  Length {
    /// The algorithm named by the prefix.
    algorithm: Algorithm,
    /// The decoded byte length.
    got:       usize,
  },
}

/// A digest tagged with its algorithm. Renders as `<algo>:<nixbase32>`, the
/// form Nix signs over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hash {
  /// A SHA-1 digest.
  Sha1([u8; 20]),
  /// A SHA-256 digest.
  Sha256([u8; 32]),
  /// A SHA-512 digest.
  Sha512([u8; 64]),
}

/// Display adapter rendering a [`enum@Hash`] in SRI `<algo>-<base64>` form.
#[derive(Debug, Clone, Copy)]
pub struct Sri<'hash>(&'hash Hash);

impl fmt::Display for Sri<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "{}-{}",
      self.0.algorithm(),
      base64::encode(self.0.digest())
    )
  }
}

impl Hash {
  /// Compute the SHA-256 hash of `bytes`.
  #[must_use]
  pub fn sha256(bytes: &[u8]) -> Self {
    Self::Sha256(Sha256::hash(bytes))
  }

  /// Tag `digest` with `algorithm`.
  ///
  /// # Errors
  ///
  /// Returns [`ParseHashError::Length`] if `digest` is not exactly
  /// [`Algorithm::digest_len`] bytes.
  pub fn new(algorithm: Algorithm, digest: &[u8]) -> Result<Self, ParseHashError> {
    let wrong_length = |_| {
      ParseHashError::Length {
        algorithm,
        got: digest.len(),
      }
    };
    Ok(match algorithm {
      Algorithm::Sha1 => Self::Sha1(digest.try_into().map_err(wrong_length)?),
      Algorithm::Sha256 => Self::Sha256(digest.try_into().map_err(wrong_length)?),
      Algorithm::Sha512 => Self::Sha512(digest.try_into().map_err(wrong_length)?),
    })
  }

  /// Parse a case-insensitive bare hex digest for `algorithm`.
  ///
  /// # Errors
  ///
  /// Returns [`ParseHashError::Hex`] if `hex` is not valid even-length hex, or
  /// [`ParseHashError::Length`] if the decoded byte length does not match
  /// `algorithm`.
  pub fn from_hex(algorithm: Algorithm, hex: &str) -> Result<Self, ParseHashError> {
    let bytes = hex_decode(hex).ok_or(ParseHashError::Hex)?;
    Self::new(algorithm, &bytes)
  }

  /// The algorithm that produced this digest.
  #[must_use]
  pub const fn algorithm(&self) -> Algorithm {
    match *self {
      Self::Sha1(_) => Algorithm::Sha1,
      Self::Sha256(_) => Algorithm::Sha256,
      Self::Sha512(_) => Algorithm::Sha512,
    }
  }

  /// The raw digest bytes.
  #[must_use]
  pub const fn digest(&self) -> &[u8] {
    match *self {
      Self::Sha1(ref digest) => digest,
      Self::Sha256(ref digest) => digest,
      Self::Sha512(ref digest) => digest,
    }
  }

  /// Display adapter for the SRI `<algo>-<base64>` form.
  #[must_use]
  pub const fn sri(&self) -> Sri<'_> {
    Sri(self)
  }

  /// Render in SRI `<algo>-<base64>` form.
  #[must_use]
  pub fn to_sri(&self) -> String {
    self.sri().to_string()
  }
}

impl FromStr for Hash {
  type Err = ParseHashError;

  fn from_str(input: &str) -> Result<Self, Self::Err> {
    if let Some((name, digest)) = input.split_once(':') {
      let algorithm = name.parse::<Algorithm>()?;
      let len = algorithm.digest_len();
      if digest.len() == len * 2 {
        return Self::from_hex(algorithm, digest);
      }
      let bytes = if digest.len() == nixbase32::encode_len(len) {
        nixbase32::decode(digest.as_bytes()).map_err(ParseHashError::Nixbase32)?
      } else {
        base64::decode(digest).map_err(ParseHashError::Base64)?
      };
      return Self::new(algorithm, &bytes);
    }

    let (name, digest) = input
      .split_once('-')
      .ok_or_else(|| ParseHashError::MissingAlgorithm(input.to_owned()))?;
    let bytes = base64::decode(digest).map_err(ParseHashError::Base64)?;
    Self::new(name.parse()?, &bytes)
  }
}

impl fmt::Display for Hash {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "{}:{}",
      self.algorithm(),
      nixbase32::encode(self.digest())
    )
  }
}

impl fmt::LowerHex for Hash {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self
      .digest()
      .iter()
      .try_for_each(|byte| write!(f, "{byte:02x}"))
  }
}

impl fmt::UpperHex for Hash {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self
      .digest()
      .iter()
      .try_for_each(|byte| write!(f, "{byte:02X}"))
  }
}

#[cfg(feature = "serde")]
impl_str_serde!(Hash, "a Nix hash");

/// Serde helper module serializing [`enum@Hash`] in SRI `<algo>-<base64>` form.
#[cfg(feature = "serde")]
pub mod sri {
  use serde::{
    Deserializer,
    Serializer,
  };

  use super::Hash;
  use crate::serde_str;

  /// Serialize `hash` as an SRI `<algo>-<base64>` string.
  ///
  /// # Errors
  ///
  /// Propagates any error from `serializer`.
  pub fn serialize<S>(hash: &Hash, serializer: S) -> Result<S::Ok, S::Error>
  where
    S: Serializer,
  {
    serializer.collect_str(&hash.sri())
  }

  /// Deserialize a [`enum@Hash`] from a string (SRI or `<algo>:<digest>`).
  ///
  /// # Errors
  ///
  /// Returns a serde error if the input is not a valid Nix hash string.
  pub fn deserialize<'de, D>(deserializer: D) -> Result<Hash, D::Error>
  where
    D: Deserializer<'de>,
  {
    serde_str::deserialize(deserializer, "a Nix hash")
  }
}

const fn nibble(digit: u8) -> Option<u8> {
  match digit {
    b'0'..=b'9' => Some(digit - b'0'),
    b'a'..=b'f' => Some(digit - b'a' + 10),
    b'A'..=b'F' => Some(digit - b'A' + 10),
    _ => None,
  }
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
  let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
  if !rest.is_empty() {
    return None;
  }
  pairs
    .iter()
    .map(|&[high, low]| Some((nibble(high)? << 4_u8) | nibble(low)?))
    .collect()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn sha256_hex_and_sri() {
    let empty = Hash::sha256(b"");
    assert_eq!(
      empty.to_string(),
      "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73"
    );
    assert_eq!(
      empty.to_sri(),
      "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
    );
    assert_eq!(
      format!("{empty:x}"),
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
      format!("{empty:X}"),
      "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    );
    assert_eq!(
      Hash::from_hex(
        Algorithm::Sha256,
        "E3b0C44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
      )
      .unwrap(),
      empty
    );

    for hash in [
      Hash::Sha1([0xAB; 20]),
      Hash::sha256(b"hello"),
      Hash::Sha512([0x0F; 64]),
    ] {
      let (lower, upper, sri) = (format!("{hash:x}"), format!("{hash:X}"), hash.to_sri());
      assert_eq!(Hash::from_hex(hash.algorithm(), &lower).unwrap(), hash);
      assert_eq!(Hash::from_hex(hash.algorithm(), &upper).unwrap(), hash);
      assert_eq!(format!("{}", hash.sri()), sri);
      assert_eq!(sri.parse::<Hash>().unwrap(), hash);
    }

    assert_eq!(
      Hash::from_hex(Algorithm::Sha256, "abc"),
      Err(ParseHashError::Hex)
    );
    assert_eq!(
      Hash::from_hex(Algorithm::Sha256, &"zz".repeat(32)),
      Err(ParseHashError::Hex)
    );
    assert_eq!(
      Hash::from_hex(Algorithm::Sha256, &"ab".repeat(20)),
      Err(ParseHashError::Length {
        algorithm: Algorithm::Sha256,
        got:       20,
      })
    );
  }

  #[cfg(feature = "serde")]
  #[test]
  fn serde_roundtrips_and_sri_helper() {
    use serde::{
      Deserialize,
      Deserializer,
      Serialize,
      Serializer,
    };

    struct SriWrap(Hash);
    impl Serialize for SriWrap {
      fn serialize<S: Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        sri::serialize(&self.0, ser)
      }
    }
    impl<'de> Deserialize<'de> for SriWrap {
      fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        sri::deserialize(de).map(Self)
      }
    }

    for algo in [Algorithm::Sha1, Algorithm::Sha256, Algorithm::Sha512] {
      let json = serde_json::to_string(&algo).unwrap();
      assert_eq!(json, format!("\"{algo}\""));
      assert_eq!(serde_json::from_str::<Algorithm>(&json).unwrap(), algo);
    }
    assert!(serde_json::from_str::<Algorithm>("\"md5\"").is_err());

    let hash = Hash::sha256(b"");
    let nix32_json = serde_json::to_string(&hash).unwrap();
    assert_eq!(nix32_json, format!("\"{hash}\""));
    assert_eq!(serde_json::from_str::<Hash>(&nix32_json).unwrap(), hash);
    assert_eq!(
      serde_json::from_str::<Hash>(&format!("\"{}\"", hash.to_sri())).unwrap(),
      hash
    );
    assert!(serde_json::from_str::<Hash>("\"not-a-hash\"").is_err());

    let sri_json = serde_json::to_string(&SriWrap(hash)).unwrap();
    assert_eq!(sri_json, format!("\"{}\"", hash.to_sri()));
    assert_eq!(serde_json::from_str::<SriWrap>(&sri_json).unwrap().0, hash);
    assert_eq!(
      serde_json::from_str::<SriWrap>(&nix32_json).unwrap().0,
      hash
    );
    assert!(serde_json::from_str::<SriWrap>("\"bogus\"").is_err());
  }
}
