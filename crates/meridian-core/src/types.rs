use meridian_crypto::{DynastyVaultPolicy, 
    compute_merkle_root, hash_domain, hash_domain_parts, Address, Hash256, HybridPqKeypair,
    Keypair, Network,
};
use serde::{Deserialize, Serialize};

/// Reference to a specific unspent output of a prior transaction.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OutPoint {
    pub txid: Hash256,
    pub vout: u32,
}

/// Transaction input spending an existing OutPoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInput {
    pub prevout: OutPoint,
    pub sequence: u32,
}

/// Transaction output locking `amount` arcs to `recipient`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutput {
    pub amount: u64,
    pub recipient: Address,
}

/// Segregated cryptographic witness authorizing an input (excluded from txid to prevent malleability).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Witness {
    Coinbase {
        height: u64,
        extra_nonce: u64,
        memo: String,
    },
    Ed25519 {
        pubkey_hex: String,
        signature_hex: String,
    },
    HybridPq {
        ed25519_pk_hex: String,
        mldsa65_pk_hex: String,
        ed25519_sig_hex: String,
        mldsa65_sig_hex: String,
    },
    /// MIP-0003 No-Fallback Dynasty Vault spend witness (Primary or M-of-N HeirThreshold).
    DynastyVault {
        policy: DynastyVaultPolicy,
        primary_sig_hex: Option<String>,
        heir_sigs: Vec<(u8, String)>,
    },
}

/// Meridian UTXO transaction with segregated witnesses and chain-id replay protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    pub version: u32,
    pub chain_id: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub lock_time: u64,
    pub witnesses: Vec<Witness>,
}

impl Transaction {
    pub fn is_coinbase(&self) -> bool {
        self.inputs.is_empty()
            && self.witnesses.len() == 1
            && matches!(self.witnesses[0], Witness::Coinbase { .. })
    }

    /// Canonical non-witness serialization used for `txid()` (malleability-free).
    pub fn serialize_base(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.chain_id.to_le_bytes());
        buf.extend_from_slice(&(self.inputs.len() as u32).to_le_bytes());
        for inp in &self.inputs {
            buf.extend_from_slice(inp.prevout.txid.as_bytes());
            buf.extend_from_slice(&inp.prevout.vout.to_le_bytes());
            buf.extend_from_slice(&inp.sequence.to_le_bytes());
        }
        buf.extend_from_slice(&(self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            buf.extend_from_slice(&out.amount.to_le_bytes());
            let addr_str = out.recipient.encode();
            buf.extend_from_slice(&(addr_str.len() as u32).to_le_bytes());
            buf.extend_from_slice(addr_str.as_bytes());
        }
        buf.extend_from_slice(&self.lock_time.to_le_bytes());
        // For coinbase transactions, bind height + extra_nonce into txid so duplicate coinbases are impossible
        if let Some(Witness::Coinbase {
            height,
            extra_nonce,
            memo,
        }) = self.witnesses.first()
        {
            if self.inputs.is_empty() {
                buf.extend_from_slice(&height.to_le_bytes());
                buf.extend_from_slice(&extra_nonce.to_le_bytes());
                buf.extend_from_slice(&(memo.len() as u32).to_le_bytes());
                buf.extend_from_slice(memo.as_bytes());
            }
        }
        buf
    }

    /// Legacy transaction version (hex witness encoding).
    pub const VERSION_V1_HEX_WITNESS: u32 = 1;
    /// MIP-0001 transaction version (compact raw binary witness encoding; ~2x smaller PQ witnesses).
    pub const VERSION_V2_BINARY_WITNESS: u32 = 2;

    /// Canonical witness serialization.
    /// - `version == 1`: legacy ASCII-hex witness fields (tags `0x00`, `0x01`, `0x02`).
    /// - `version >= 2` (MIP-0001): raw binary witness fields (tags `0x10`, `0x11`, `0x12`),
    ///   eliminating the 2.00x hex-encoding bloat on Hybrid PQ (Ed25519 + ML-DSA-65) transactions.
    pub fn serialize_witnesses(&self) -> Vec<u8> {
        let binary = self.version >= Self::VERSION_V2_BINARY_WITNESS;
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&(self.witnesses.len() as u32).to_le_bytes());
        let push_field = |buf: &mut Vec<u8>, hex_str: &str| {
            if binary {
                match hex::decode(hex_str) {
                    Ok(raw) => {
                        buf.extend_from_slice(&(raw.len() as u32).to_le_bytes());
                        buf.extend_from_slice(&raw);
                    }
                    Err(_) => {
                        // Malformed hex falls back to raw ASCII bytes; consensus still rejects invalid hex.
                        buf.extend_from_slice(&(hex_str.len() as u32).to_le_bytes());
                        buf.extend_from_slice(hex_str.as_bytes());
                    }
                }
            } else {
                buf.extend_from_slice(&(hex_str.len() as u32).to_le_bytes());
                buf.extend_from_slice(hex_str.as_bytes());
            }
        };
        for w in &self.witnesses {
            match w {
                Witness::Coinbase {
                    height,
                    extra_nonce,
                    memo,
                } => {
                    buf.push(if binary { 0x10 } else { 0x00 });
                    buf.extend_from_slice(&height.to_le_bytes());
                    buf.extend_from_slice(&extra_nonce.to_le_bytes());
                    buf.extend_from_slice(&(memo.len() as u32).to_le_bytes());
                    buf.extend_from_slice(memo.as_bytes());
                }
                Witness::Ed25519 {
                    pubkey_hex,
                    signature_hex,
                } => {
                    buf.push(if binary { 0x11 } else { 0x01 });
                    push_field(&mut buf, pubkey_hex);
                    push_field(&mut buf, signature_hex);
                }
                Witness::HybridPq {
                    ed25519_pk_hex,
                    mldsa65_pk_hex,
                    ed25519_sig_hex,
                    mldsa65_sig_hex,
                } => {
                    buf.push(if binary { 0x12 } else { 0x02 });
                    for s in [ed25519_pk_hex, mldsa65_pk_hex, ed25519_sig_hex, mldsa65_sig_hex] {
                        push_field(&mut buf, s);
                    }
                }
                Witness::DynastyVault {
                    policy,
                    primary_sig_hex,
                    heir_sigs,
                } => {
                    buf.push(if binary { 0x13 } else { 0x03 });
                    buf.extend_from_slice(policy.policy_commitment().as_bytes());
                    match primary_sig_hex {
                        Some(sig) => {
                            buf.push(1);
                            push_field(&mut buf, sig);
                        }
                        None => buf.push(0),
                    }
                    buf.extend_from_slice(&(heir_sigs.len() as u32).to_le_bytes());
                    for (idx, sig) in heir_sigs {
                        buf.push(*idx);
                        push_field(&mut buf, sig);
                    }
                }
            }
        }
        buf
    }

    /// Malleability-immune transaction ID (excludes non-coinbase witnesses).
    pub fn txid(&self) -> Hash256 {
        hash_domain("meridian/tx/v1", &self.serialize_base())
    }

    /// Full witness-committed transaction hash.
    pub fn wtxid(&self) -> Hash256 {
        let base = self.txid();
        let wit = self.serialize_witnesses();
        hash_domain_parts("meridian/wtx/v1", &[base.as_bytes(), &wit])
    }

    /// Deterministic signing hash for input `input_index`, bound to `chain_id` for replay protection.
    pub fn sighash(&self, input_index: usize) -> Hash256 {
        let base = self.serialize_base();
        hash_domain_parts(
            "meridian/sighash/v1",
            &[
                &self.chain_id.to_le_bytes(),
                &(input_index as u32).to_le_bytes(),
                &base,
            ],
        )
    }

    /// Approximate serialized transaction size in bytes (used for fee-rate & block weight caps).
    pub fn encoded_size(&self) -> usize {
        self.serialize_base().len() + self.serialize_witnesses().len()
    }

    /// Create a coinbase transaction paying `reward_arcs` to `miner_address` (or zero-output genesis).
    pub fn new_coinbase(
        network: Network,
        height: u64,
        reward_arcs: u64,
        miner_address: Option<Address>,
        extra_nonce: u64,
        memo: impl Into<String>,
    ) -> Self {
        let outputs = match (miner_address, reward_arcs) {
            (Some(addr), amt) if amt > 0 => vec![TxOutput {
                amount: amt,
                recipient: addr,
            }],
            _ => Vec::new(),
        };
        Self {
            version: 1,
            chain_id: network.chain_id(),
            inputs: Vec::new(),
            outputs,
            lock_time: 0,
            witnesses: vec![Witness::Coinbase {
                height,
                extra_nonce,
                memo: memo.into(),
            }],
        }
    }

    /// Sign every input with the corresponding Ed25519 keypair.
    pub fn sign_ed25519(&mut self, keypairs: &[&Keypair]) {
        assert_eq!(self.inputs.len(), keypairs.len());
        self.witnesses = keypairs
            .iter()
            .enumerate()
            .map(|(idx, kp)| {
                let sh = self.sighash(idx);
                let sig = kp.sign(sh.as_bytes());
                Witness::Ed25519 {
                    pubkey_hex: hex::encode(kp.public_key_bytes()),
                    signature_hex: hex::encode(sig),
                }
            })
            .collect();
    }

    /// Sign every input with a Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 keypair.
    pub fn sign_hybrid_pq(&mut self, keypairs: &[&HybridPqKeypair]) -> Result<(), String> {
        assert_eq!(self.inputs.len(), keypairs.len());
        let mut wits = Vec::with_capacity(keypairs.len());
        for (idx, kp) in keypairs.iter().enumerate() {
            let sh = self.sighash(idx);
            let sig = kp.sign(sh.as_bytes()).map_err(|e| e.to_string())?;
            wits.push(Witness::HybridPq {
                ed25519_pk_hex: hex::encode(kp.ed25519.public_key_bytes()),
                mldsa65_pk_hex: hex::encode(&kp.mldsa_pk),
                ed25519_sig_hex: hex::encode(sig.ed25519_sig),
                mldsa65_sig_hex: hex::encode(sig.mldsa65_sig),
            });
        }
        self.witnesses = wits;
        Ok(())
    }
}

/// Meridian block header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Protocol version + BIP-9-style governance signaling bits (base version = 0x2000_0001).
    pub version: u32,
    pub height: u64,
    pub prev_hash: Hash256,
    pub merkle_root: Hash256,
    pub witness_root: Hash256,
    /// Unix timestamp in seconds.
    pub timestamp: u64,
    /// Compact 256-bit difficulty target.
    pub bits: u32,
    /// Mining nonce.
    pub nonce: u64,
    /// PoW algorithm identifier (1 = mrd-memdag, 2 = mrd-vwork, 3 = mrd-hybrid).
    pub pow_algo: u8,
    /// Optional auxiliary PoW proof (used by verifiable sequential work candidate).
    pub aux_proof_hex: String,
}

impl BlockHeader {
    /// Base version with BIP-9-style top signaling bits (0x2000_0000 | 1).
    pub const BASE_VERSION: u32 = 0x2000_0001;

    /// Deterministic hash over all header fields EXCEPT `nonce` and `aux_proof_hex`.
    /// Fed directly into the PoW evaluation function.
    pub fn pow_commitment(&self) -> Hash256 {
        let mut buf = Vec::with_capacity(140);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.height.to_le_bytes());
        buf.extend_from_slice(self.prev_hash.as_bytes());
        buf.extend_from_slice(self.merkle_root.as_bytes());
        buf.extend_from_slice(self.witness_root.as_bytes());
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&self.bits.to_le_bytes());
        buf.push(self.pow_algo);
        hash_domain("meridian/header/pow-commit/v1", &buf)
    }

    /// Canonical full block header hash (identifies the block uniquely in the chain).
    pub fn block_hash(&self) -> Hash256 {
        let commit = self.pow_commitment();
        hash_domain_parts(
            "meridian/header/hash/v1",
            &[
                commit.as_bytes(),
                &self.nonce.to_le_bytes(),
                self.aux_proof_hex.as_bytes(),
            ],
        )
    }

    pub fn aux_proof_bytes(&self) -> Result<Vec<u8>, hex::FromHexError> {
        if self.aux_proof_hex.is_empty() {
            Ok(Vec::new())
        } else {
            if self.aux_proof_hex.bytes().any(|b| matches!(b, b'A'..=b'F')) {
                return Err(hex::FromHexError::InvalidHexCharacter { c: 'A', index: 0 });
            }
            hex::decode(&self.aux_proof_hex)
        }
    }

    /// Check if governance signaling bit `bit` (0..=27) is set.
    pub fn signals_bit(&self, bit: u8) -> bool {
        if bit > 27 || (self.version & 0xe000_0000) != 0x2000_0000 {
            return false;
        }
        ((self.version >> bit) & 1) == 1
    }
}

/// Complete Meridian block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Hash256 {
        self.header.block_hash()
    }

    pub fn compute_roots(txs: &[Transaction]) -> (Hash256, Hash256) {
        let txids: Vec<Hash256> = txs.iter().map(Transaction::txid).collect();
        let wtxids: Vec<Hash256> = txs.iter().map(Transaction::wtxid).collect();
        (compute_merkle_root(&txids), compute_merkle_root(&wtxids))
    }

    pub fn encoded_size(&self) -> usize {
        160 + self
            .transactions
            .iter()
            .map(Transaction::encoded_size)
            .sum::<usize>()
    }
}

/// Unspent Transaction Output stored in the UTXO set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UtxoEntry {
    pub outpoint: OutPoint,
    pub output: TxOutput,
    pub height: u64,
    pub is_coinbase: bool,
}

/// Undo information captured when a block is applied, allowing exact atomic rollback on reorg.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockUndo {
    pub spent_utxos: Vec<UtxoEntry>,
    pub created_outpoints: Vec<OutPoint>,
}
