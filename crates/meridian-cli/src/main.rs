use clap::{Parser, Subcommand};
use meridian_core::{Transaction, TxInput, TxOutput, UtxoEntry};
use meridian_crypto::{
    decode_recovery_token, encode_recovery_token, verify_merkle_proof, Address, EncryptedKeystore,
    Hash256, KdfParams, MerkleProof, Network,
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
    }
}
