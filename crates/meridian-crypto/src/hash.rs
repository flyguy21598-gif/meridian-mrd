use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// 32-byte cryptographic digest used throughout Meridian (BLAKE3-256).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_hex(s: &str) -> Result<Self, hex::FromHexError> {
        let raw = hex::decode(s)?;
        if raw.len() != 32 {
            return Err(hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Ok(Self(arr))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Count leading zero bits (used for diagnostics and difficulty display).
    pub fn leading_zeros(&self) -> u32 {
        let mut total = 0u32;
        for b in self.0 {
            if b == 0 {
                total += 8;
            } else {
                total += b.leading_zeros();
                break;
            }
        }
        total
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({})", &self.to_hex()[..16])
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl Serialize for Hash256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Domain-separated BLAKE3-256 hash.
/// Domain separation prevents cross-protocol collision and length-extension confusion.
pub fn hash_domain(domain: &str, data: &[u8]) -> Hash256 {
    let mut hasher = blake3::Hasher::new();
    let dbytes = domain.as_bytes();
    hasher.update(&(dbytes.len() as u32).to_le_bytes());
    hasher.update(dbytes);
    hasher.update(data);
    Hash256(*hasher.finalize().as_bytes())
}

/// Domain-separated hash over multiple byte slices without extra allocation.
pub fn hash_domain_parts(domain: &str, parts: &[&[u8]]) -> Hash256 {
    let mut hasher = blake3::Hasher::new();
    let dbytes = domain.as_bytes();
    hasher.update(&(dbytes.len() as u32).to_le_bytes());
    hasher.update(dbytes);
    for p in parts {
        hasher.update(&(p.len() as u64).to_le_bytes());
        hasher.update(p);
    }
    Hash256(*hasher.finalize().as_bytes())
}

/// Expand arbitrary-length deterministic pseudorandom bytes via BLAKE3 XOF.
pub fn xof_domain(domain: &str, seed: &[u8], out: &mut [u8]) {
    let mut hasher = blake3::Hasher::new();
    let dbytes = domain.as_bytes();
    hasher.update(&(dbytes.len() as u32).to_le_bytes());
    hasher.update(dbytes);
    hasher.update(seed);
    let mut reader = hasher.finalize_xof();
    reader.fill(out);
}
