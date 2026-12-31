mod web_ui;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::Html,
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use meridian_core::{
    Block, Blockchain, ChainParams, ChainTipInfo, GovernanceSignalingReport, Transaction, TxInput,
    TxOutput, PUBLIC_MAINNET_LAUNCH_BLOCKED,
};
use meridian_crypto::{
    encode_recovery_token, generate_merkle_proof, verify_merkle_proof, Address,
    EncryptedKeystore, Hash256, KdfParams, Network,
};
use meridian_monetary::{format_mrd, ARCS_PER_MRD, CURRENCY_NAME, CURRENCY_TICKER};
use meridian_net::{NetworkStats, P2pState};
use meridian_pow::{mine_nonce, PowAlgorithm};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "meridian-node", about = "Meridian (MRD) Full Node & Mining Engine")]
struct Args {
    /// Node identifier string.
    #[arg(long, default_value = "node-1")]
    node_id: String,
    /// Directory for persistent SQLite blockchain database.
    #[arg(long, default_value = "./data/node-1")]
    data_dir: PathBuf,
    /// HTTP REST API & Web UI listen address.
    #[arg(long, default_value = "127.0.0.1:18400")]
    http_addr: String,
    /// P2P TCP listen address.
    #[arg(long, default_value = "127.0.0.1:19400")]
    p2p_addr: String,
    /// Initial peer addresses to connect to (repeatable).
    #[arg(long = "peer")]
    peers: Vec<String>,
    /// DNS seed hostnames to resolve for peer discovery (repeatable; defaults to port 19401).
    #[arg(long = "dns-seed")]
    dns_seeds: Vec<String>,
    /// Enable continuous background PoW mining.
    #[arg(long, default_value_t = false)]
    mine: bool,
    /// Miner reward address (`tmrd1...`); auto-generated ephemeral address if omitted.
    #[arg(long)]
    miner_address: Option<String>,
    /// PoW algorithm: hybrid (default), memdag, vwork.
    #[arg(long, default_value = "hybrid")]
    pow_algo: String,
    /// Fast test difficulty mode (easier initial target for rapid local testing).
    #[arg(long, default_value_t = false)]
    fast_test: bool,
    /// Public WAN testnet preset (isolated wire magic 0x50544d52, 30s blocks, pinned genesis).
    #[arg(long, default_value_t = false)]
    public_testnet: bool,
    /// Optional governance signaling bit (0..=27) to set in mined blocks.
    #[arg(long)]
    signal_bit: Option<u8>,
    /// Public explorer mode: blocks admin/wallet/mining/isolation endpoints unless `--admin-token` is provided.
    #[arg(long, default_value_t = false)]
    public_read_only: bool,
    /// Optional Bearer token required for admin endpoints when `--public-read-only` is active.
    #[arg(long)]
    admin_token: Option<String>,
}

struct AppState {
    chain: Arc<Mutex<Blockchain>>,
    p2p: Arc<P2pState>,
    mining_enabled: Arc<AtomicBool>,
    miner_address: Address,
    pow_algo: PowAlgorithm,
    signal_bits: u32,
    public_read_only: bool,
    admin_token: Option<String>,
    preset: &'static str,
}

#[derive(Serialize)]
struct NodeInfoResponse {
    currency_name: &'static str,
    currency_ticker: &'static str,
    version: &'static str,
    git_commit: &'static str,
    node_id: String,
    preset: &'static str,
    network_magic: String,
    genesis_hash: Hash256,
    mainnet_launch_blocked: bool,
    consensus_override_possible: bool,
    mining_enabled: bool,
    miner_address: String,
    pow_algorithm: &'static str,
    recommended_fee_rate: u64,
    tip: ChainTipInfo,
    /// Probabilistic-finality disclaimer (>50% hashrate attacker defeats any confirmation depth; Attack #1).
    finality_warning: &'static str,
    /// `[attacker_hashrate_share, reorg_success_probability]` at 6 confirmations (Nakamoto §11 model).
    reorg_risk_at_6_confirmations: Vec<(f64, f64)>,
}

#[derive(Serialize)]
struct BlockSummary {
    height: u64,
    hash: Hash256,
    prev_hash: Hash256,
    timestamp: u64,
    bits: u32,
    nonce: u64,
    pow_algo: u8,
    tx_count: usize,
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct HeadersQuery {
    from: Option<u64>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct ConnectPeerReq {
    addr: String,
}

#[derive(Deserialize)]
struct IsolateReq {
    isolated: bool,
}

#[derive(Deserialize)]
struct CreateWalletReq {
    passphrase: String,
}

#[derive(Serialize)]
struct CreateWalletResp {
    address: String,
    recovery_token: String,
    keystore: EncryptedKeystore,
}

#[derive(Deserialize)]
struct SendWalletReq {
    keystore: EncryptedKeystore,
    passphrase: String,
    to_address: String,
    amount_arcs: u64,
}

#[derive(Deserialize)]
struct MerchantInvoiceReq {
    address: String,
    amount_arcs: u64,
    memo: Option<String>,
}

#[derive(Serialize)]
struct MerchantInvoiceResp {
    payment_uri: String,
    address: String,
    amount_mrd: String,
    qr_svg: String,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    if args.public_testnet && args.fast_test {
        panic!("--public-testnet and --fast-test cannot be combined");
    }
    let (mut params, preset) = if args.public_testnet {
        (ChainParams::public_testnet(), "public-testnet")
    } else if args.fast_test {
        (ChainParams::fast_test(), "fast-test")
    } else {
        (ChainParams::private_testnet(), "private-testnet")
    };

    let pow_algo = match args.pow_algo.as_str() {
        "memdag" => PowAlgorithm::MemoryDag,
        "vwork" => PowAlgorithm::VerifiableWork,
        _ => PowAlgorithm::Hybrid,
    };
    params.allowed_pow_algos = vec![pow_algo];

    let db_path = args.data_dir.join("meridian.sqlite");
    let chain = Blockchain::open(&db_path, params).expect("open blockchain db");
    let genesis_hash = chain
        .storage
        .get_main_hash_by_height(0)
        .ok()
        .flatten()
        .unwrap_or(Hash256::ZERO);
    let chain = Arc::new(Mutex::new(chain));

    let miner_address = match args.miner_address {
        Some(ref s) => Address::decode(s).expect("valid --miner-address"),
        None => meridian_crypto::Keypair::generate().address(Network::Testnet),
    };

    let p2p = P2pState::new(args.node_id.clone(), args.p2p_addr.clone(), chain.clone());
    let peers_state_path = args.data_dir.join("peers_state.json");
    if let Ok(bans_loaded) = p2p.load_peer_state(&peers_state_path).await {
        if bans_loaded > 0 {
            info!("Loaded {bans_loaded} persisted peer ban(s) from {}", peers_state_path.display());
        }
    }
    p2p.clone()
        .start_listener()
        .await
        .expect("start P2P listener");

    // Dial initial peers in background
    for peer in args.peers {
        let p = p2p.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            if let Err(e) = p.connect_peer(peer.clone()).await {
                warn!("Initial dial {peer} failed: {e}");
            }
        });
    }

    // Resolve DNS seeds, dial known peers every 15s, and persist peers_state.json every 60s
    {
        let p = p2p.clone();
        let dns_seeds = args.dns_seeds.clone();
        let state_path = peers_state_path.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            if !dns_seeds.is_empty() {
                let discovered = p.resolve_dns_seeds(&dns_seeds, 19401).await;
                info!("DNS seed discovery added {discovered} candidate peer(s)");
            }
            let dialed = p.clone().dial_known_peers().await;
            if dialed > 0 {
                info!("Dialed {dialed} known/seed peer(s)");
            }
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
            interval.tick().await;
            let mut ticks = 0u64;
            loop {
                interval.tick().await;
                ticks += 1;
                if !dns_seeds.is_empty() && ticks % 4 == 0 {
                    let _ = p.resolve_dns_seeds(&dns_seeds, 19401).await;
                }
                let _ = p.clone().dial_known_peers().await;
                if ticks % 4 == 0 {
                    if let Err(e) = p.save_peer_state(&state_path).await {
                        warn!("Failed to persist peer state to {}: {e}", state_path.display());
                    }
                }
            }
        });
    }

    let mining_enabled = Arc::new(AtomicBool::new(args.mine));
    let signal_bits = args.signal_bit.map(|b| 1u32 << (b.min(27))).unwrap_or(0);

    let state = Arc::new(AppState {
        chain: chain.clone(),
        p2p: p2p.clone(),
        mining_enabled: mining_enabled.clone(),
        miner_address: miner_address.clone(),
        pow_algo,
        signal_bits,
        public_read_only: args.public_read_only,
        admin_token: args.admin_token.clone(),
        preset,
    });
    info!(
        "Initialized Meridian preset={preset} magic=0x{:08x} genesis={genesis_hash}",
        p2p.chain_id
    );

    // Background miner loop
    if args.mine {
        let m_state = state.clone();
        tokio::spawn(async move {
            let mut extra_nonce = 1u64;
            loop {
                if !m_state.mining_enabled.load(Ordering::Relaxed) {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    continue;
                }
                let mined = mine_single_block_blocking(&m_state, extra_nonce).await;
                extra_nonce = extra_nonce.wrapping_add(1);
                if let Ok(blk) = mined {
                    let bhash = blk.hash();
                    let h = blk.header.height;
                    let accept = m_state.chain.lock().unwrap().submit_block(blk.clone());
                    if accept.is_ok() {
                        info!("Mined & accepted block #{h} ({bhash})");
                        m_state.p2p.broadcast_block(blk).await;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            }
        });
    }

    let app = Router::new()
        .route("/", get(|| async { Html(web_ui::WEB_UI_HTML) }))
        .route("/api/v1/info", get(api_info))
        .route("/api/v1/state/digest", get(api_state_digest))
        .route("/api/v1/blocks", get(api_blocks))
        .route("/api/v1/block/height/:height", get(api_block_by_height))
        .route("/api/v1/block/hash/:hash", get(api_block_by_hash))
        .route("/api/v1/headers", get(api_headers))
        .route("/api/v1/tx/:txid", get(api_tx))
        .route("/api/v1/proof/:txid", get(api_spv_proof))
        .route("/api/v1/address/:addr", get(api_address))
        .route("/api/v1/mempool", get(api_mempool))
        .route("/api/v1/tx/submit", post(api_submit_tx))
        .route("/api/v1/block/submit", post(api_submit_block))
        .route("/api/v1/mine/once", post(api_mine_once))
        .route("/api/v1/peers", get(api_peers))
        .route("/api/v1/peers/connect", post(api_connect_peer))
        .route("/api/v1/network/isolate", post(api_isolate))
        .route("/api/v1/governance", get(api_governance))
        .route("/api/v1/wallet/create", post(api_wallet_create))
        .route("/api/v1/wallet/send", post(api_wallet_send))
        .route("/api/v1/merchant/invoice", post(api_merchant_invoice))
        .route("/api/v1/admin/backup", post(api_backup))
        // No CORS layer: the bundled web UI is same-origin. Cross-origin browsers get no
        // Access-Control-Allow-* headers, and state-changing requests carrying a foreign
        // Origin are rejected outright (defense against drive-by CSRF on a localhost node).
        .layer(axum::middleware::from_fn_with_state(state.clone(), public_read_only_guard))
        .layer(axum::middleware::from_fn(same_origin_guard))
        .with_state(state);

    let bind_http = if args.http_addr == "127.0.0.1:18400" {
        if let Ok(port) = std::env::var("PORT") {
            format!("0.0.0.0:{port}")
        } else {
            args.http_addr.clone()
        }
    } else {
        args.http_addr.clone()
    };
    let listener = tokio::net::TcpListener::bind(&bind_http)
        .await
        .expect("bind http addr");
    info!(
        "Meridian node '{}' HTTP/UI listening on http://{} (P2P {}, miner={})",
        args.node_id, args.http_addr, args.p2p_addr, miner_address
    );
    axum::serve(listener, app).await.expect("serve http");
}

async fn mine_single_block_blocking(
    state: &Arc<AppState>,
    extra_nonce: u64,
) -> Result<Block, String> {
    let (mut template, dag, pow_cfg, algo) = {
        let mut chain = state.chain.lock().unwrap();
        let tpl = chain
            .build_block_template(
                state.miner_address.clone(),
                state.pow_algo,
                state.signal_bits,
                extra_nonce,
            )
            .map_err(|e| e.to_string())?;
        let dag = chain
            .get_or_build_dag(tpl.header.height)
            .map_err(|e| e.to_string())?;
        (tpl, dag, chain.params.pow_config, state.pow_algo)
    };

    tokio::task::spawn_blocking(move || {
        let commit = template.header.pow_commitment();
        let res = mine_nonce(
            algo,
            &commit,
            template.header.bits,
            &dag,
            &pow_cfg,
            extra_nonce.wrapping_mul(10_000),
            5_000_000,
            None,
        )
        .ok_or_else(|| "nonce search exhausted".to_string())?;
        template.header.nonce = res.nonce;
        template.header.aux_proof_hex = hex::encode(res.aux_proof);
        Ok(template)
    })
    .await
    .map_err(|e| e.to_string())?
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn public_read_only_guard(
    State(st): State<Arc<AppState>>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if st.public_read_only {
        let path = req.uri().path();
        let is_restricted = matches!(
            path,
            "/api/v1/mine/once"
                | "/api/v1/peers/connect"
                | "/api/v1/network/isolate"
                | "/api/v1/admin/backup"
                | "/api/v1/wallet/create"
                | "/api/v1/wallet/send"
                | "/api/v1/block/submit"
                | "/api/v1/tx/submit"
        );
        if is_restricted {
            let authorized = st.admin_token.as_deref().map_or(false, |tok| {
                let expected = format!("Bearer {tok}");
                req.headers()
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(|h| constant_time_eq_bytes(h.as_bytes(), expected.as_bytes()))
                    .unwrap_or(false)
            });
            if !authorized {
                return (
                    StatusCode::FORBIDDEN,
                    "endpoint disabled in --public-read-only mode",
                )
                    .into_response();
            }
        }
    }
    next.run(req).await
}

async fn same_origin_guard(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let safe = matches!(*req.method(), axum::http::Method::GET | axum::http::Method::HEAD);
    if !safe {
        if let Some(origin) = req.headers().get(axum::http::header::ORIGIN) {
            let host = req
                .headers()
                .get(axum::http::header::HOST)
                .and_then(|h| h.to_str().ok())
                .unwrap_or("");
            let o = origin.to_str().unwrap_or("");
            let authority = o
                .split("://")
                .nth(1)
                .unwrap_or("")
                .split('/')
                .next()
                .unwrap_or("");
            if authority.is_empty() || authority.contains('@') || authority != host {
                return (StatusCode::FORBIDDEN, "cross-origin state-changing request refused").into_response();
            }
        }
    }
    next.run(req).await
}

/// Consistent online backup (`VACUUM INTO` + atomic non-overwriting link) written only under `<data_dir>/backups/`.
async fn api_backup(State(st): State<Arc<AppState>>) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let ts = Blockchain::now_unix_secs();
    let (path, height) = {
        let chain = st.chain.lock().unwrap();
        let base = chain
            .storage
            .db_path()
            .and_then(|p| p.parent())
            .ok_or((StatusCode::BAD_REQUEST, "in-memory node has no backup directory".to_string()))?
            .join("backups");
        let path = base.join(format!("{ts}.sqlite"));
        chain.storage.backup_to(&path).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        (path, chain.tip_meta().map(|m| m.height).unwrap_or(0))
    };
    let mut file = std::fs::File::open(&path).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total_bytes = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_bytes += n as u64;
    }
    Ok(Json(serde_json::json!({
        "path": path.to_string_lossy(),
        "bytes": total_bytes,
        "sha256": hex::encode(hasher.finalize()),
        "tip_height_at_snapshot_or_later": height,
    })))
}

async fn api_info(State(st): State<Arc<AppState>>) -> Json<NodeInfoResponse> {
    if st.p2p.peer_count().await == 0 {
        let p = st.p2p.clone();
        tokio::spawn(async move {
            let _ = p.dial_known_peers().await;
        });
    }
    let chain = st.chain.lock().unwrap();
    let tip = chain.tip_info().expect("tip info");
    let rec_fee = chain.recommended_fee_rate();
    let genesis_hash = chain
        .storage
        .get_main_hash_by_height(0)
        .ok()
        .flatten()
        .unwrap_or(Hash256::ZERO);
    let network_magic = format!("0x{:08x}", chain.params.network_magic);
    Json(NodeInfoResponse {
        currency_name: CURRENCY_NAME,
        currency_ticker: CURRENCY_TICKER,
        version: env!("CARGO_PKG_VERSION"),
        git_commit: env!("MERIDIAN_GIT_COMMIT"),
        node_id: st.p2p.node_id.clone(),
        preset: st.preset,
        network_magic,
        genesis_hash,
        mainnet_launch_blocked: PUBLIC_MAINNET_LAUNCH_BLOCKED,
        consensus_override_possible: false,
        mining_enabled: st.mining_enabled.load(Ordering::Relaxed),
        miner_address: st.miner_address.encode(),
        pow_algorithm: st.pow_algo.name(),
        recommended_fee_rate: rec_fee,
        tip,
        finality_warning: meridian_core::finality::FINALITY_WARNING,
        reorg_risk_at_6_confirmations: meridian_core::finality::risk_table(6),
    })
}

/// Atomic snapshot of chain tip, 6-block finalized checkpoint, and canonical SHA-256 digest
/// over the complete sorted UTXO set (matching meridian-audit / Go / Python differential verifiers).
async fn api_state_digest(
    State(st): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    use sha2::{Digest, Sha256};
    let chain = st.chain.lock().unwrap();
    let tip = chain
        .tip_meta()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let total_supply = chain
        .storage
        .total_utxo_supply()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let utxos = chain
        .storage
        .all_utxos()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let canonical = serde_json::to_vec(&utxos)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let utxo_set_sha256 = hex::encode(Sha256::digest(&canonical));
    let checkpoint_height = tip.height.saturating_sub(6);
    let checkpoint_hash = chain
        .storage
        .get_main_hash_by_height(checkpoint_height)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .unwrap_or(Hash256::ZERO);
    let reorg_count = chain
        .storage
        .get_reorg_count()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "git_commit": env!("MERIDIAN_GIT_COMMIT"),
        "node_id": st.p2p.node_id,
        "preset": st.preset,
        "height": tip.height,
        "tip_hash": tip.hash.to_hex(),
        "cumulative_work": tip.cum_work.to_string(),
        "total_supply_arcs": total_supply,
        "utxo_count": utxos.len(),
        "utxo_set_sha256": utxo_set_sha256,
        "checkpoint_height": checkpoint_height,
        "checkpoint_hash": checkpoint_hash.to_hex(),
        "reorg_count": reorg_count,
    })))
}

async fn api_blocks(
    State(st): State<Arc<AppState>>,
    Query(q): Query<LimitQuery>,
) -> Json<Vec<BlockSummary>> {
    let limit = q.limit.unwrap_or(20).min(100);
    let chain = st.chain.lock().unwrap();
    let tip_h = chain.tip_meta().map(|m| m.height).unwrap_or(0);
    let mut out = Vec::new();
    let mut h = tip_h;
    for _ in 0..limit {
        if let Ok(Some(blk)) = chain.storage.get_main_block_by_height(h) {
            out.push(BlockSummary {
                height: blk.header.height,
                hash: blk.hash(),
                prev_hash: blk.header.prev_hash,
                timestamp: blk.header.timestamp,
                bits: blk.header.bits,
                nonce: blk.header.nonce,
                pow_algo: blk.header.pow_algo,
                tx_count: blk.transactions.len(),
            });
        }
        if h == 0 {
            break;
        }
        h -= 1;
    }
    Json(out)
}

async fn api_block_by_height(
    State(st): State<Arc<AppState>>,
    Path(height): Path<u64>,
) -> Result<Json<Block>, (StatusCode, String)> {
    let chain = st.chain.lock().unwrap();
    match chain.storage.get_main_block_by_height(height) {
        Ok(Some(b)) => Ok(Json(b)),
        _ => Err((StatusCode::NOT_FOUND, format!("block #{height} not found"))),
    }
}

async fn api_block_by_hash(
    State(st): State<Arc<AppState>>,
    Path(hash_str): Path<String>,
) -> Result<Json<Block>, (StatusCode, String)> {
    let hash = Hash256::from_hex(&hash_str)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid hash hex".into()))?;
    let chain = st.chain.lock().unwrap();
    match chain.storage.get_block(&hash) {
        Ok(Some(b)) => Ok(Json(b)),
        _ => Err((StatusCode::NOT_FOUND, "block not found".into())),
    }
}

async fn api_headers(
    State(st): State<Arc<AppState>>,
    Query(q): Query<HeadersQuery>,
) -> Json<Vec<meridian_core::BlockHeader>> {
    let from = q.from.unwrap_or(0);
    let limit = q.limit.unwrap_or(50).min(500);
    let chain = st.chain.lock().unwrap();
    let tip_h = chain.tip_meta().map(|m| m.height).unwrap_or(0);
    let mut out = Vec::new();
    let mut h = from;
    while h <= tip_h && out.len() < limit {
        if let Ok(Some(blk)) = chain.storage.get_main_block_by_height(h) {
            out.push(blk.header);
        }
        h += 1;
    }
    Json(out)
}

async fn api_tx(
    State(st): State<Arc<AppState>>,
    Path(txid_str): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let txid = Hash256::from_hex(&txid_str)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid txid hex".into()))?;
    let chain = st.chain.lock().unwrap();
    if let Some(entry) = chain.mempool.get(&txid) {
        return Ok(Json(serde_json::json!({
            "status": "mempool",
            "confirmations": 0,
            "fee_arcs": entry.fee,
            "transaction": entry.tx,
            "finality_warning": meridian_core::finality::FINALITY_WARNING,
            "reorg_risk": meridian_core::finality::risk_table(0)
                .iter().map(|(q, p)| serde_json::json!({"attacker_share": q, "reorg_probability": p})).collect::<Vec<_>>()
        })));
    }
    if let Ok(Some((confs, loc))) = chain.get_confirmations(&txid) {
        if let Ok(Some(blk)) = chain.storage.get_block(&loc.block_hash) {
            if let Some(tx) = blk.transactions.get(loc.tx_index) {
                return Ok(Json(serde_json::json!({
                    "status": "confirmed",
                    "confirmations": confs,
                    "block_height": loc.block_height,
                    "block_hash": loc.block_hash,
                    "tx_index": loc.tx_index,
                    "transaction": tx,
                    "finality_warning": meridian_core::finality::FINALITY_WARNING,
                    "reorg_risk": meridian_core::finality::risk_table(confs)
                        .iter().map(|(q, p)| serde_json::json!({"attacker_share": q, "reorg_probability": p})).collect::<Vec<_>>()
                })));
            }
        }
    }
    Err((StatusCode::NOT_FOUND, "transaction not found".into()))
}

async fn api_spv_proof(
    State(st): State<Arc<AppState>>,
    Path(txid_str): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let txid = Hash256::from_hex(&txid_str)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid txid hex".into()))?;
    let chain = st.chain.lock().unwrap();
    let (confs, loc) = chain
        .get_confirmations(&txid)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "confirmed transaction not found".into()))?;
    let blk = chain
        .storage
        .get_block(&loc.block_hash)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "block not found".into()))?;
    let txids: Vec<Hash256> = blk.transactions.iter().map(Transaction::txid).collect();
    let proof = generate_merkle_proof(&txids, loc.tx_index)
        .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "proof generation failed".into()))?;
    let verified = verify_merkle_proof(&proof, &blk.header.merkle_root);
    Ok(Json(serde_json::json!({
        "txid": txid,
        "block_height": loc.block_height,
        "block_hash": loc.block_hash,
        "merkle_root": blk.header.merkle_root,
        "confirmations": confs,
        "proof_verified": verified,
        "proof": proof
    })))
}

async fn api_address(
    State(st): State<Arc<AppState>>,
    Path(addr): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    Address::decode(&addr).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let chain = st.chain.lock().unwrap();
    let (spendable, immature, utxos) = chain
        .get_balance(&addr)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::json!({
        "address": addr,
        "spendable_arcs": spendable,
        "immature_arcs": immature,
        "spendable_mrd": format_mrd(spendable),
        "immature_mrd": format_mrd(immature),
        "utxo_count": utxos.len(),
        "utxos": utxos
    })))
}

async fn api_mempool(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let chain = st.chain.lock().unwrap();
    Json(serde_json::json!({
        "count": chain.mempool.len(),
        "total_bytes": chain.mempool.total_bytes(),
        "recommended_fee_rate": chain.recommended_fee_rate(),
        "entries": chain.mempool.all_entries()
    }))
}

async fn api_submit_tx(
    State(st): State<Arc<AppState>>,
    Json(tx): Json<Transaction>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let txid = {
        let mut chain = st.chain.lock().unwrap();
        chain
            .submit_transaction(tx.clone())
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    st.p2p.broadcast_tx(tx).await;
    Ok(Json(serde_json::json!({ "accepted": true, "txid": txid })))
}

async fn api_submit_block(
    State(st): State<Arc<AppState>>,
    Json(block): Json<Block>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let acc = {
        let mut chain = st.chain.lock().unwrap();
        chain
            .submit_block(block.clone())
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    st.p2p.broadcast_block(block).await;
    Ok(Json(serde_json::json!({ "accepted": true, "result": acc })))
}

async fn api_mine_once(
    State(st): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let extra = Blockchain::now_unix_secs();
    let blk = mine_single_block_blocking(&st, extra)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let acc = {
        let mut chain = st.chain.lock().unwrap();
        chain
            .submit_block(blk.clone())
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    st.p2p.broadcast_block(blk).await;
    Ok(Json(serde_json::json!({ "mined": true, "result": acc })))
}

async fn api_peers(State(st): State<Arc<AppState>>) -> Json<NetworkStats> {
    Json(st.p2p.stats().await)
}

async fn api_connect_peer(
    State(st): State<Arc<AppState>>,
    Json(req): Json<ConnectPeerReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    st.p2p
        .clone()
        .connect_peer(req.addr.clone())
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(serde_json::json!({ "connected": req.addr })))
}

async fn api_isolate(
    State(st): State<Arc<AppState>>,
    Json(req): Json<IsolateReq>,
) -> Json<serde_json::Value> {
    st.p2p.set_isolated(req.isolated).await;
    Json(serde_json::json!({ "isolated": req.isolated }))
}

async fn api_governance(
    State(st): State<Arc<AppState>>,
) -> Result<Json<GovernanceSignalingReport>, (StatusCode, String)> {
    let chain = st.chain.lock().unwrap();
    chain
        .get_governance_signaling(100)
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn api_wallet_create(
    Json(req): Json<CreateWalletReq>,
) -> Result<Json<CreateWalletResp>, (StatusCode, String)> {
    if req.passphrase.len() < 12 {
        return Err((
            StatusCode::BAD_REQUEST,
            "passphrase must be at least 12 characters".into(),
        ));
    }
    let params = KdfParams {
        memory_kib: 65_536,
        iterations: 3,
        parallelism: 1,
    };
    let (ks, seed) = EncryptedKeystore::create(Network::Testnet, &req.passphrase, params)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let token = encode_recovery_token(&seed);
    let addr = ks.primary_address.clone();
    Ok(Json(CreateWalletResp {
        address: addr,
        recovery_token: token,
        keystore: ks,
    }))
}

async fn api_wallet_send(
    State(st): State<Arc<AppState>>,
    Json(req): Json<SendWalletReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let kp = req
        .keystore
        .active_keypair(&req.passphrase)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
    let from_addr = kp.address(Network::Testnet);
    let to_addr =
        Address::decode(&req.to_address).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let tx = {
        let chain = st.chain.lock().unwrap();
        let tip_h = chain.tip_meta().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?.height;
        let (_, _, utxos) = chain
            .get_balance(&from_addr.encode())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let fee_arcs = 100_000u64; // 0.001 MRD deterministic fee covering typical tx size
        let needed = req
            .amount_arcs
            .checked_add(fee_arcs)
            .ok_or((StatusCode::BAD_REQUEST, "amount overflow".into()))?;

        let mut selected = Vec::new();
        let mut total_in = 0u64;
        for u in utxos {
            if u.is_coinbase && tip_h + 1 < u.height + chain.params.coinbase_maturity {
                continue;
            }
            total_in = total_in.saturating_add(u.output.amount);
            selected.push(u);
            if total_in >= needed {
                break;
            }
        }
        if total_in < needed {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("insufficient spendable funds: have {total_in} arcs, need {needed} arcs"),
            ));
        }

        let mut outputs = vec![TxOutput {
            amount: req.amount_arcs,
            recipient: to_addr,
        }];
        let change = total_in - needed;
        if change > 0 {
            outputs.push(TxOutput {
                amount: change,
                recipient: from_addr,
            });
        }
        let inputs: Vec<TxInput> = selected
            .iter()
            .map(|u| TxInput {
                prevout: u.outpoint.clone(),
                sequence: 0,
            })
            .collect();
        let mut tx = Transaction {
            version: 1,
            chain_id: chain.params.network_magic,
            inputs,
            outputs,
            lock_time: 0,
            witnesses: Vec::new(),
        };
        let kp_refs: Vec<&_> = (0..tx.inputs.len()).map(|_| &kp).collect();
        tx.sign_ed25519(&kp_refs);
        tx
    };

    let txid = {
        let mut chain = st.chain.lock().unwrap();
        chain
            .submit_transaction(tx.clone())
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?
    };
    st.p2p.broadcast_tx(tx).await;
    Ok(Json(serde_json::json!({
        "broadcast": true,
        "txid": txid,
        "amount_mrd": format_mrd(req.amount_arcs)
    })))
}

/// Format `amount_arcs` as exact decimal MRD without floating-point rounding.
fn format_exact_mrd_decimal(amount_arcs: u64) -> String {
    let whole = amount_arcs / ARCS_PER_MRD;
    let frac = amount_arcs % ARCS_PER_MRD;
    format!("{whole}.{frac:08}")
}

/// RFC 3986 unreserved-set percent encoding for URI query values (UTF-8 safe).
fn percent_encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Build a canonical `meridian:` payment URI preserving exact integer amounts and UTF-8 memos.
fn build_merchant_payment_uri(address: &str, amount_arcs: u64, memo: Option<&str>) -> String {
    let amount_str = format_exact_mrd_decimal(amount_arcs);
    let memo_part = memo
        .filter(|s| !s.is_empty())
        .map(|m| format!("&memo={}", percent_encode_uri_component(m)))
        .unwrap_or_default();
    format!("meridian:{address}?amount={amount_str}{memo_part}")
}

async fn api_merchant_invoice(
    Json(req): Json<MerchantInvoiceReq>,
) -> Result<Json<MerchantInvoiceResp>, (StatusCode, String)> {
    Address::decode(&req.address).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    let uri = build_merchant_payment_uri(&req.address, req.amount_arcs, req.memo.as_deref());
    let qr_svg = render_iso_qr_svg(&uri)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("qr encode failed: {e}")))?;
    Ok(Json(MerchantInvoiceResp {
        payment_uri: uri,
        address: req.address,
        amount_mrd: format_mrd(req.amount_arcs),
        qr_svg,
    }))
}

/// Render a standards-compliant ISO/IEC 18004 QR Code SVG encoding the exact payment URI.
fn render_iso_qr_svg(payload: &str) -> Result<String, qrcode::types::QrError> {
    let code = qrcode::QrCode::with_error_correction_level(payload.as_bytes(), qrcode::EcLevel::M)?;
    let svg = code
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(qrcode::render::svg::Color("#0b0f17"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .build();
    Ok(svg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn percent_decode_uri_component(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                out.push(u8::from_str_radix(hex_str, 16).unwrap());
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out).unwrap()
    }

    fn parse_merchant_payment_uri(uri: &str) -> (String, u64, Option<String>) {
        let rest = uri.strip_prefix("meridian:").expect("meridian: scheme");
        let (addr, query) = rest.split_once('?').expect("query params");
        let mut amount_arcs = None;
        let mut memo = None;
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').expect("k=v pair");
            match k {
                "amount" => {
                    let (w, f) = v.split_once('.').expect("decimal amount");
                    assert_eq!(f.len(), 8, "amount must have 8 fractional digits");
                    let whole: u64 = w.parse().unwrap();
                    let frac: u64 = f.parse().unwrap();
                    amount_arcs = Some(whole * ARCS_PER_MRD + frac);
                }
                "memo" => memo = Some(percent_decode_uri_component(v)),
                other => panic!("unexpected query param: {other}"),
            }
        }
        (addr.to_string(), amount_arcs.expect("amount present"), memo)
    }

    #[test]
    fn merchant_qr_svg_is_valid_iso_18004_qr_code() {
        let uri = "meridian:tmrd1qtestaddress000000000000000000000000000000?amount=1.25000000&memo=coffee";
        let code = qrcode::QrCode::with_error_correction_level(uri.as_bytes(), qrcode::EcLevel::M)
            .expect("URI must encode as valid ISO/IEC 18004 QR code");
        assert!(code.width() >= 21);
        let svg = render_iso_qr_svg(uri).expect("SVG render must succeed");
        assert!(svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
        assert!(svg.contains("<path"));
    }

    #[test]
    fn merchant_invoice_roundtrips_exact_amounts_and_special_char_memos() {
        let addr = meridian_crypto::Keypair::generate().address(Network::Testnet).encode();
        // Includes 1 arc, standard amount, and >2^53 arcs (where f64 would lose exact precision!)
        let cases: &[(u64, Option<&str>)] = &[
            (1, None),
            (125_000_000, Some("Coffee & Tea")),
            (9_007_199_254_740_993, Some("Order #42: 100% paid + tip=5? (café)")),
            (u64::MAX, Some("max-u64-exact-check")),
        ];
        for &(amount_arcs, memo) in cases {
            let uri = build_merchant_payment_uri(&addr, amount_arcs, memo);
            let (parsed_addr, parsed_arcs, parsed_memo) = parse_merchant_payment_uri(&uri);
            assert_eq!(parsed_addr, addr);
            assert_eq!(parsed_arcs, amount_arcs, "exact integer amount must round-trip without f64 loss");
            assert_eq!(parsed_memo.as_deref(), memo, "memo with reserved URI chars/UTF-8 must round-trip");
            // Verify ISO/IEC 18004 QR encoding succeeds for every case
            let svg = render_iso_qr_svg(&uri).expect("QR SVG encode must succeed");
            assert!(svg.contains("<svg") && svg.contains("<path"));

            // Independent scanner verification: rasterize SVG -> PNG via rsvg-convert and decode via zbarimg
            let has_scanners = std::process::Command::new("which")
                .args(["rsvg-convert", "zbarimg"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if has_scanners {
                let tmp = std::env::temp_dir().join(format!("mrd_qr_{}_{amount_arcs}", std::process::id()));
                let svg_path = tmp.with_extension("svg");
                let png_path = tmp.with_extension("png");
                std::fs::write(&svg_path, &svg).unwrap();
                let conv = std::process::Command::new("rsvg-convert")
                    .args(["-w", "400", "-h", "400", svg_path.to_str().unwrap(), "-o", png_path.to_str().unwrap()])
                    .status()
                    .unwrap();
                assert!(conv.success(), "rsvg-convert must rasterize QR SVG");
                let scan = std::process::Command::new("zbarimg")
                    .args(["--raw", "-q", png_path.to_str().unwrap()])
                    .output()
                    .unwrap();
                let _ = std::fs::remove_file(&svg_path);
                let _ = std::fs::remove_file(&png_path);
                assert!(scan.status.success(), "independent zbarimg scanner must decode rendered QR");
                let decoded = String::from_utf8(scan.stdout).unwrap();
                assert_eq!(
                    decoded.trim_end_matches(['\r', '\n']),
                    uri,
                    "independent QR scanner output must match payment URI byte-for-byte"
                );
            }
        }
    }
}
