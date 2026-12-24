use crate::hash::hash_domain;
use serde::{Deserialize, Serialize};
use thiserror::Error;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc830a3;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AddressError {
    #[error("invalid address format")]
    InvalidFormat,
    #[error("unknown network prefix: {0}")]
    UnknownPrefix(String),
    #[error("invalid checksum")]
    InvalidChecksum,
    #[error("invalid payload length: {0}")]
    InvalidLength(usize),
    #[error("unsupported address version: {0}")]
    UnsupportedVersion(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Network {
    /// Reserved specification mainnet prefix (`mrd1...`).
    /// Public mainnet launch is explicitly blocked in software until external audits complete.
    MainnetSpec,
    /// Private testnet prefix (`tmrd1...`).
    Testnet,
}

impl Network {
    pub fn hrp(&self) -> &'static str {
        match self {
            Network::MainnetSpec => "mrd",
            Network::Testnet => "tmrd",
        }
    }

    pub fn chain_id(&self) -> u32 {
        match self {
            Network::MainnetSpec => 0x4D52_4401, // "MRD\x01"
            Network::Testnet => 0x544D_5244,     // "TMRD"
        }
    }

    pub fn from_hrp(hrp: &str) -> Result<Self, AddressError> {
        match hrp {
            "mrd" => Ok(Network::MainnetSpec),
            "tmrd" => Ok(Network::Testnet),
            other => Err(AddressError::UnknownPrefix(other.to_string())),
        }
    }
}

/// Cryptographic agility version tag embedded in every Meridian address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum AddressVersion {
    /// Version 0: Ed25519 public key hash (20 bytes of BLAKE3-256).
    V0Ed25519 = 0,
    /// Version 1: Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 public key hash (20 bytes).
    V1HybridPq = 1,
    /// Version 2: MIP-0003 No-Fallback Dynasty Vault policy commitment (20 bytes).
    V2DynastyVault = 2,
}

impl AddressVersion {
    pub fn from_u8(v: u8) -> Result<Self, AddressError> {
        match v {
            0 => Ok(Self::V0Ed25519),
            1 => Ok(Self::V1HybridPq),
            2 => Ok(Self::V2DynastyVault),
            other => Err(AddressError::UnsupportedVersion(other)),
        }
    }
}

/// Meridian protocol address: network HRP + agility version + 20-byte key hash + Bech32m checksum.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Address {
    pub network: Network,
    pub version: AddressVersion,
    pub hash160: [u8; 20],
}

impl Address {
    pub fn from_ed25519_pubkey(network: Network, pubkey: &[u8; 32]) -> Self {
        let digest = hash_domain("meridian/addr/v0/ed25519", pubkey);
        let mut hash160 = [0u8; 20];
        hash160.copy_from_slice(&digest.0[..20]);
        Self {
            network,
            version: AddressVersion::V0Ed25519,
            hash160,
        }
    }

    pub fn from_hybrid_pq_pubkeys(
        network: Network,
        ed25519_pk: &[u8; 32],
        mldsa65_pk: &[u8],
    ) -> Self {
        let mut buf = Vec::with_capacity(32 + mldsa65_pk.len());
        buf.extend_from_slice(ed25519_pk);
        buf.extend_from_slice(mldsa65_pk);
        let digest = hash_domain("meridian/addr/v1/hybrid-ed25519-mldsa65", &buf);
        let mut hash160 = [0u8; 20];
        hash160.copy_from_slice(&digest.0[..20]);
        Self {
            network,
            version: AddressVersion::V1HybridPq,
            hash160,
        }
    }

    pub fn from_dynasty_vault_policy(
        network: Network,
        policy: &crate::dynasty_vault::DynastyVaultPolicy,
    ) -> Self {
        let digest = policy.policy_commitment();
        let mut hash160 = [0u8; 20];
        hash160.copy_from_slice(&digest.0[..20]);
        Self {
            network,
            version: AddressVersion::V2DynastyVault,
            hash160,
        }
    }

    pub fn encode(&self) -> String {
        let hrp = self.network.hrp();
        let mut data = Vec::with_capacity(34);
        data.push(self.version as u8);
        data.extend(convert_bits(&self.hash160, 8, 5, true).expect("8->5 conversion never fails"));
        let checksum = create_checksum(hrp, &data);
        let mut out = String::with_capacity(hrp.len() + 1 + data.len() + checksum.len());
        out.push_str(hrp);
        out.push('1');
        for v in data.into_iter().chain(checksum) {
            out.push(CHARSET[v as usize] as char);
        }
        out
    }

    pub fn decode(s: &str) -> Result<Self, AddressError> {
        let lower = s.to_ascii_lowercase();
        let pos = lower.rfind('1').ok_or(AddressError::InvalidFormat)?;
        if pos == 0 || pos + 7 > lower.len() {
            return Err(AddressError::InvalidFormat);
        }
        let hrp = &lower[..pos];
        let network = Network::from_hrp(hrp)?;
        let data_part = &lower[pos + 1..];
        let mut values = Vec::with_capacity(data_part.len());
        for b in data_part.bytes() {
            let idx = CHARSET
                .iter()
                .position(|&c| c == b)
                .ok_or(AddressError::InvalidFormat)? as u8;
            values.push(idx);
        }
        if !verify_checksum(hrp, &values) {
            return Err(AddressError::InvalidChecksum);
        }
        let payload = &values[..values.len() - 6];
        if payload.is_empty() {
            return Err(AddressError::InvalidLength(0));
        }
        let version = AddressVersion::from_u8(payload[0])?;
        let raw = convert_bits(&payload[1..], 5, 8, false).ok_or(AddressError::InvalidFormat)?;
        if raw.len() != 20 {
            return Err(AddressError::InvalidLength(raw.len()));
        }
        let mut hash160 = [0u8; 20];
        hash160.copy_from_slice(&raw);
        Ok(Self {
            network,
            version,
            hash160,
        })
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.encode())
    }
}

impl Serialize for Address {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::decode(&s).map_err(serde::de::Error::custom)
    }
}

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn verify_checksum(hrp: &str, data: &[u8]) -> bool {
    let mut combined = hrp_expand(hrp);
    combined.extend_from_slice(data);
    polymod(&combined) == BECH32M_CONST
}

fn create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0u8; 6]);
    let p = polymod(&values) ^ BECH32M_CONST;
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = ((p >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

fn convert_bits(data: &[u8], from_bits: u32, to_bits: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to_bits) - 1;
    let mut ret = Vec::new();
    for &value in data {
        if (value as u32) >> from_bits != 0 {
            return None;
        }
        acc = (acc << from_bits) | (value as u32);
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return None;
    }
    Some(ret)
}
