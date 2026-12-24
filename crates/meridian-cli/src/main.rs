use clap::{Parser, Subcommand};
use meridian_core::{Transaction, TxInput, TxOutput, UtxoEntry};
use meridian_crypto::{
    decode_recovery_token, encode_recovery_token, verify_merkle_proof, Address, EncryptedKeystore,
    DynastyVaultPolicy, EncryptedDeviceSecretBackup, FuzzyEnclaveVault, Hash256,
    HybridPqKeypair, KdfParams, MerkleProof, Network, FEATURE_VECTOR_BYTES,
};
use meridian_monetary::{format_mrd, ARCS_PER_MRD};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "meridian-cli", about = "Meridian (MRD) Encrypted Wallet & Light SPV Client")]
struct Cli {
    /// Node HTTP API URL.
    #[arg(long, default_value = "http://127.0.0.1:18400")]
    rpc: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a new Argon2id + ChaCha20-Poly1305 encrypted wallet file.
    WalletCreate {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        passphrase: String,
    },
    /// Restore a wallet file from a checksummed recovery token (`MRD-SEED-...`).
    WalletRestore {
        #[arg(long)]
        token: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        passphrase: String,
    },
    /// Rotate to a fresh derived address while keeping historical addresses tracked.
    WalletRotate {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        passphrase: String,
    },
    /// Query balance and UTXOs for an address from a full node.
    Balance {
        #[arg(long)]
        address: String,
    },
    /// Sign a transaction locally using an encrypted wallet file and broadcast it.
    Send {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        passphrase: String,
        #[arg(long)]
        to: String,
        /// Amount in MRD (e.g. 5.25).
        #[arg(long)]
        amount_mrd: f64,
        /// Fee in arcs (default 100000 = 0.001 MRD).
        #[arg(long, default_value_t = 100_000)]
        fee_arcs: u64,
    },
    /// Independently verify a transaction's SPV Merkle inclusion proof against a block header.
    SpvVerify {
        #[arg(long)]
        txid: String,
    },
    /// Query node status and chain tip.
    Info,
    /// Generate a v1 Hybrid Post-Quantum (Ed25519 + ML-DSA-65) keypair and Bech32m address.
    PqKeygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Create a MIP-0003 No-Fallback Dynasty Vault policy JSON and v2 Bech32m vault address.
    VaultCreate {
        #[arg(long)]
        primary_pk_hex: String,
        #[arg(long = "heir-pk-hex", required = true)]
        heir_pk_hex: Vec<String>,
        #[arg(long)]
        threshold: u8,
        #[arg(long)]
        liveness_expiry: u64,
        #[arg(long)]
        hard_sunset: Option<u64>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Enroll a MIP-0002 Layer-0 Golay [24,12,8] FuzzyEnclaveVault + passphrase-encrypted DeviceSecret backup.
    FuzzyEnroll {
        /// 66-byte (132 hex char) local feature reading.
        #[arg(long)]
        reading_hex: String,
        /// 32-byte (64 hex char) hardware-bound device secret.
        #[arg(long)]
        device_secret_hex: String,
        /// 32-byte (64 hex char) master seed to protect.
        #[arg(long)]
        master_seed_hex: String,
        /// Passphrase to seal the EncryptedDeviceSecretBackup (Scenario B recovery).
        #[arg(long)]
        backup_passphrase: String,
        #[arg(long)]
        out: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let client = reqwest::Client::new();

    match cli.cmd {
        Cmd::WalletCreate { out, passphrase } => {
            let (ks, seed) = EncryptedKeystore::create(
                Network::Testnet,
                &passphrase,
                KdfParams::default(),
            )
            .expect("create keystore");
            if let Some(p) = out.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            std::fs::write(&out, serde_json::to_string_pretty(&ks).unwrap())
                .expect("write keystore");
            let token = encode_recovery_token(&seed);
            println!("Wallet created: {}", out.display());
            println!("Primary Address: {}", ks.primary_address);
            println!("Recovery Token (STORE OFFLINE): {token}");
        }
        Cmd::WalletRestore {
            token,
            out,
            passphrase,
        } => {
            let seed = decode_recovery_token(&token).expect("valid recovery token");
            let ks = EncryptedKeystore::from_master_seed(
                Network::Testnet,
                &seed,
                0,
                Vec::new(),
                &passphrase,
                KdfParams::default(),
            )
            .expect("rebuild keystore");
            if let Some(p) = out.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            std::fs::write(&out, serde_json::to_string_pretty(&ks).unwrap())
                .expect("write restored keystore");
            println!("Wallet restored to: {}", out.display());
            println!("Primary Address: {}", ks.primary_address);
        }
        Cmd::WalletRotate { wallet, passphrase } => {
            let raw = std::fs::read_to_string(&wallet).expect("read wallet");
            let mut ks: EncryptedKeystore = serde_json::from_str(&raw).expect("parse wallet");
            let new_addr = ks.rotate_key(&passphrase).expect("rotate key");
            std::fs::write(&wallet, serde_json::to_string_pretty(&ks).unwrap())
                .expect("save rotated wallet");
            println!("Key rotated! New active address: {new_addr}");
            println!("Historical addresses: {:?}", ks.rotated_addresses);
        }
        Cmd::Balance { address } => {
            let resp: serde_json::Value = client
                .get(format!("{}/api/v1/address/{}", cli.rpc, address))
                .send()
                .await
                .expect("rpc balance")
                .json()
                .await
                .expect("json");
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
        }
        Cmd::Send {
            wallet,
            passphrase,
            to,
            amount_mrd,
            fee_arcs,
        } => {
            let raw = std::fs::read_to_string(&wallet).expect("read wallet");
            let ks: EncryptedKeystore = serde_json::from_str(&raw).expect("parse wallet");
            let kp = ks.active_keypair(&passphrase).expect("unlock wallet");
            let from_addr = kp.address(Network::Testnet);
            let to_addr = Address::decode(&to).expect("valid recipient address");
            let amount_arcs = (amount_mrd * ARCS_PER_MRD as f64).round() as u64;

            let bal_resp: serde_json::Value = client
                .get(format!("{}/api/v1/address/{}", cli.rpc, from_addr.encode()))
                .send()
                .await
                .expect("fetch utxos")
                .json()
                .await
                .expect("parse utxos");
            let utxos: Vec<UtxoEntry> =
                serde_json::from_value(bal_resp["utxos"].clone()).expect("utxo list");

            let needed = amount_arcs.checked_add(fee_arcs).expect("overflow");
            let mut chosen = Vec::new();
            let mut sum = 0u64;
            for u in utxos {
                sum += u.output.amount;
                chosen.push(u);
                if sum >= needed {
                    break;
                }
            }
            if sum < needed {
                eprintln!(
                    "Insufficient funds: have {}, need {}",
                    format_mrd(sum),
                    format_mrd(needed)
                );
                std::process::exit(1);
            }
            let mut outputs = vec![TxOutput {
                amount: amount_arcs,
                recipient: to_addr,
            }];
            if sum > needed {
                outputs.push(TxOutput {
                    amount: sum - needed,
                    recipient: from_addr,
                });
            }
            let inputs: Vec<TxInput> = chosen
                .iter()
                .map(|u| TxInput {
                    prevout: u.outpoint.clone(),
                    sequence: 0,
                })
                .collect();
            let mut tx = Transaction {
                version: 1,
                chain_id: Network::Testnet.chain_id(),
                inputs,
                outputs,
                lock_time: 0,
                witnesses: Vec::new(),
            };
            let refs: Vec<&_> = (0..tx.inputs.len()).map(|_| &kp).collect();
            tx.sign_ed25519(&refs);

            let res = client
                .post(format!("{}/api/v1/tx/submit", cli.rpc))
                .json(&tx)
                .send()
                .await
                .expect("submit tx");
            let status = res.status();
            let text = res.text().await.unwrap_or_default();
            println!("HTTP {status}: {text}");
        }
        Cmd::SpvVerify { txid } => {
            let resp: serde_json::Value = client
                .get(format!("{}/api/v1/proof/{}", cli.rpc, txid))
                .send()
                .await
                .expect("fetch proof")
                .json()
                .await
                .expect("parse proof");
            let root = Hash256::from_hex(resp["merkle_root"].as_str().expect("merkle_root"))
                .expect("valid root");
            let proof: MerkleProof =
                serde_json::from_value(resp["proof"].clone()).expect("valid proof");
            let ok = verify_merkle_proof(&proof, &root);
            println!(
                "SPV Independent Verification for tx {} in block #{}: {}",
                txid,
                resp["block_height"],
                if ok { "VALID" } else { "INVALID" }
            );
            if !ok {
                std::process::exit(1);
            }
        }
        Cmd::Info => {
            let resp: serde_json::Value = client
                .get(format!("{}/api/v1/info", cli.rpc))
                .send()
                .await
                .expect("rpc info")
                .json()
                .await
                .expect("json");
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
        }
        Cmd::PqKeygen { out } => {
            let kp = HybridPqKeypair::generate().expect("generate hybrid pq keypair");
            let ed_pk = kp.ed25519.public_key_bytes();
            let addr = Address::from_hybrid_pq_pubkeys(Network::Testnet, &ed_pk, &kp.mldsa_pk);
            let doc = serde_json::json!({
                "address": addr.encode(),
                "ed25519_pk_hex": hex::encode(ed_pk),
                "ed25519_sk_hex": hex::encode(kp.ed25519.secret_bytes()),
                "mldsa65_pk_hex": hex::encode(&kp.mldsa_pk),
                "mldsa65_sk_hex": hex::encode(&kp.mldsa_sk),
            });
            if let Some(p) = out.parent() { let _ = std::fs::create_dir_all(p); }
            std::fs::write(&out, serde_json::to_string_pretty(&doc).unwrap()).expect("write pq key");
            println!("Hybrid PQ Keypair written: {}", out.display());
            println!("v1 Hybrid PQ Address: {}", addr.encode());
        }
        Cmd::VaultCreate { primary_pk_hex, heir_pk_hex, threshold, liveness_expiry, hard_sunset, out } => {
            let primary_pubkey: [u8; 32] = hex::decode(&primary_pk_hex).expect("hex").try_into().expect("32-byte pk");
            let heir_pubkeys: Vec<[u8; 32]> = heir_pk_hex
                .iter()
                .map(|h| hex::decode(h).expect("hex").try_into().expect("32-byte heir pk"))
                .collect();
            let policy = DynastyVaultPolicy {
                primary_pubkey,
                heir_pubkeys,
                heir_threshold: threshold,
                liveness_expiry_height: liveness_expiry,
                hard_sunset_height: hard_sunset,
            };
            policy.validate().expect("invalid dynasty vault policy");
            let addr = Address::from_dynasty_vault_policy(Network::Testnet, &policy);
            let doc = serde_json::json!({
                "vault_address": addr.encode(),
                "policy_commitment": policy.policy_commitment().to_hex(),
                "policy": policy,
            });
            if let Some(p) = out.parent() { let _ = std::fs::create_dir_all(p); }
            std::fs::write(&out, serde_json::to_string_pretty(&doc).unwrap()).expect("write vault");
            println!("Dynasty Vault created: {}", out.display());
            println!("v2 Vault Address: {}", addr.encode());
            println!("Policy Commitment: {}", policy.policy_commitment().to_hex());
        }
        Cmd::FuzzyEnroll { reading_hex, device_secret_hex, master_seed_hex, backup_passphrase, out } => {
            let reading: [u8; FEATURE_VECTOR_BYTES] = hex::decode(&reading_hex).expect("hex").try_into().expect("66-byte reading");
            let dev: [u8; 32] = hex::decode(&device_secret_hex).expect("hex").try_into().expect("32-byte device secret");
            let seed: [u8; 32] = hex::decode(&master_seed_hex).expect("hex").try_into().expect("32-byte master seed");
            let vault = FuzzyEnclaveVault::enroll(&reading, &dev, &seed, KdfParams::default(), 0).expect("enroll vault");
            let backup = EncryptedDeviceSecretBackup::seal(&dev, &backup_passphrase, KdfParams::default()).expect("seal backup");
            let doc = serde_json::json!({ "fuzzy_vault": vault, "device_secret_backup": backup });
            if let Some(p) = out.parent() { let _ = std::fs::create_dir_all(p); }
            std::fs::write(&out, serde_json::to_string_pretty(&doc).unwrap()).expect("write fuzzy vault");
            println!("MIP-0002 FuzzyEnclaveVault + DeviceSecretBackup written: {}", out.display());
        }
    }
}
