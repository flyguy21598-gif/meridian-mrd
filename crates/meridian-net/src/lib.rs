#![forbid(unsafe_code)]

pub mod protocol;

pub use protocol::{compact_decode_json, compact_encode_json, read_frame, write_frame, write_frame_compact, NetMessage, WireError, MAX_FRAME_BYTES, PROTOCOL_VERSION, PROTOCOL_VERSION_COMPACT};

use meridian_core::{Block, Blockchain, Transaction};
use meridian_crypto::Hash256;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

pub const BAN_THRESHOLD: u32 = 100;
/// Per-connection message token bucket: burst capacity and sustained refill rate.
pub const BUCKET_CAPACITY: f64 = 200.0;
pub const BUCKET_REFILL_PER_SEC: f64 = 50.0;
pub const BUCKET_EXCEEDED_PENALTY: u32 = 10;
pub const ORPHAN_REJECTED_PENALTY: u32 = 20;
pub const ORPHAN_IN_SYNC_PENALTY: u32 = 5;
/// Minimum spacing between orphan-triggered catch-up requests per connection.
pub const ORPHAN_SYNC_MIN_INTERVAL_MS: u128 = 1000;
/// Safe wire-payload budget for a single `NetMessage::Blocks` IBD response, leaving 64 KiB
/// headroom below `MAX_FRAME_BYTES` (4 MiB) so full Hybrid PQ blocks (~2.03 MB JSON each)
/// never trigger `WireError::FrameTooLarge`.
pub const MAX_BLOCKS_BATCH_WIRE_BYTES: usize = MAX_FRAME_BYTES - 65_536;
/// WAN P2P connection slot limits (Eclipse / FD-exhaustion defense).
pub const MAX_INBOUND_PEERS: usize = 32;
pub const MAX_OUTBOUND_PEERS: usize = 8;
/// Slowloris defense: max time to receive the initial Handshake frame.
pub const HANDSHAKE_TIMEOUT_SECS: u64 = 10;
/// Idle peer disconnect timeout.
pub const IDLE_READ_TIMEOUT_SECS: u64 = 120;

/// Return the IPv4 `/16` prefix `(a, b)` for non-loopback addresses (Eclipse subnet-diversity check).
/// Returns `None` for loopback or IPv6 so local multi-node testnets are unaffected.
pub fn ipv4_subnet16(addr: &str) -> Option<(u8, u8)> {
    let sa = addr.parse::<std::net::SocketAddr>().ok()?;
    match sa.ip() {
        std::net::IpAddr::V4(v4) if !v4.is_loopback() => {
            let o = v4.octets();
            Some((o[0], o[1]))
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistedPeerState {
    pub known_addrs: Vec<String>,
    pub banned_peers: Vec<String>,
}

/// Pack consecutive blocks into a single `NetMessage::Blocks` batch whose serialized JSON
/// stays within `max_wire_bytes`. Always admits at least the first block if it fits individually.
pub fn pack_blocks_for_wire(blocks: impl IntoIterator<Item = Block>, max_wire_bytes: usize) -> Vec<Block> {
    let mut out = Vec::new();
    let mut used = 32usize; // `{"Blocks":[]}` envelope overhead
    for blk in blocks {
        let est = serde_json::to_vec(&blk).map(|v| v.len() + 1).unwrap_or(usize::MAX);
        if !out.is_empty() && used.saturating_add(est) > max_wire_bytes {
            break;
        }
        used = used.saturating_add(est);
        out.push(blk);
    }
    out
}

/// Socket-level peer identity used for scoring and bans. It cannot be chosen by the peer:
/// non-loopback peers are identified by IP (ephemeral ports are free for an attacker to change);
/// loopback peers by full `ip:port` so local multi-node testnets stay distinguishable.
/// The self-declared handshake `listen_addr` is NEVER used for scoring (anti-framing).
pub fn peer_identity(sock: &std::net::SocketAddr) -> String {
    if sock.ip().is_loopback() {
        sock.to_string()
    } else {
        sock.ip().to_string()
    }
}

fn identity_of_addr_str(addr: &str) -> String {
    match addr.parse::<std::net::SocketAddr>() {
        Ok(sa) => peer_identity(&sa),
        Err(_) => addr.to_string(),
    }
}

/// Classic token bucket (monotonic clock).
pub struct TokenBucket {
    tokens: f64,
    last: Instant,
    capacity: f64,
    refill: f64,
}

impl TokenBucket {
    pub fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self { tokens: capacity, last: Instant::now(), capacity, refill: refill_per_sec }
    }
    pub fn take(&mut self) -> bool {
        self.take_at(Instant::now())
    }
    pub fn take_at(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.refill).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSnapshot {
    pub addr: String,
    pub node_id: String,
    pub tip_height: u64,
    pub misbehavior_score: u32,
    pub connected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkStats {
    pub node_id: String,
    pub listen_addr: String,
    pub isolated: bool,
    pub connected_peers: usize,
    pub banned_peers: Vec<String>,
    pub peers: Vec<PeerSnapshot>,
    pub blocks_received: u64,
    pub txs_received: u64,
    pub invalid_messages_rejected: u64,
    #[serde(default)]
    pub bans_total: u64,
    #[serde(default)]
    pub throttle_events: u64,
    #[serde(default)]
    pub orphan_syncs_suppressed: u64,
}

struct ActivePeer {
    /// Socket identity (scoring key).
    key: String,
    /// Self-declared listen address (metadata only; never used for scoring or bans).
    addr: String,
    node_id: String,
    tip_height: u64,
    outbound: bool,
    tx_out: mpsc::UnboundedSender<NetMessage>,
}

pub struct P2pState {
    pub node_id: String,
    pub listen_addr: String,
    pub chain_id: u32,
    pub chain: Arc<Mutex<Blockchain>>,
    peers: RwLock<HashMap<String, ActivePeer>>,
    scores: RwLock<HashMap<String, u32>>,
    banned: RwLock<HashSet<String>>,
    known_addrs: RwLock<HashSet<String>>,
    isolated: RwLock<bool>,
    blocks_received: RwLock<u64>,
    txs_received: RwLock<u64>,
    invalid_rejected: RwLock<u64>,
    bans_total: AtomicU64,
    throttle_events: AtomicU64,
    orphan_syncs_suppressed: AtomicU64,
}

impl P2pState {
    pub fn new(
        node_id: String,
        listen_addr: String,
        chain: Arc<Mutex<Blockchain>>,
    ) -> Arc<Self> {
        let chain_id = chain.lock().unwrap().params.network_magic;
        Arc::new(Self {
            node_id,
            listen_addr,
            chain_id,
            chain,
            peers: RwLock::new(HashMap::new()),
            scores: RwLock::new(HashMap::new()),
            banned: RwLock::new(HashSet::new()),
            known_addrs: RwLock::new(HashSet::new()),
            isolated: RwLock::new(false),
            blocks_received: RwLock::new(0),
            txs_received: RwLock::new(0),
            invalid_rejected: RwLock::new(0),
            bans_total: AtomicU64::new(0),
            throttle_events: AtomicU64::new(0),
            orphan_syncs_suppressed: AtomicU64::new(0),
        })
    }

    /// Start listening for inbound TCP peers.
    pub async fn start_listener(self: Arc<Self>) -> Result<(), std::io::Error> {
        let listener = TcpListener::bind(&self.listen_addr).await?;
        info!("P2P listening on {}", self.listen_addr);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, peer_sock)) => {
                        let peer_key = peer_identity(&peer_sock);
                        let inbound_cnt = self.peers.read().await.values().filter(|p| !p.outbound).count();
                        if inbound_cnt >= MAX_INBOUND_PEERS {
                            warn!("Inbound peer cap ({MAX_INBOUND_PEERS}) reached; dropping {peer_key}");
                            continue;
                        }
                        let state = self.clone();
                        tokio::spawn(async move {
                            state.handle_connection(stream, peer_key, false).await;
                        });
                    }
                    Err(e) => {
                        warn!("P2P accept error: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
        });
        Ok(())
    }

    /// Dial an outbound peer by host:port.
    pub async fn connect_peer(self: Arc<Self>, addr: String) -> Result<(), String> {
        if addr == self.listen_addr {
            return Ok(());
        }
        if self.banned.read().await.contains(&identity_of_addr_str(&addr)) {
            return Err(format!("peer {addr} is banned"));
        }
        if *self.isolated.read().await {
            return Err("node is currently network-isolated".into());
        }
        {
            let peers = self.peers.read().await;
            if peers.values().any(|p| p.addr == addr) {
                return Ok(());
            }
            let outbound_cnt = peers.values().filter(|p| p.outbound).count();
            if outbound_cnt >= MAX_OUTBOUND_PEERS {
                return Err(format!("outbound peer cap ({MAX_OUTBOUND_PEERS}) reached"));
            }
            if let Some(sub) = ipv4_subnet16(&addr) {
                if peers.values().filter(|p| p.outbound).any(|p| ipv4_subnet16(&p.addr) == Some(sub)) {
                    return Err(format!("outbound /16 subnet {:?} already occupied (Eclipse defense)", sub));
                }
            }
        }
        let stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("failed to dial {addr}: {e}"))?;
        self.known_addrs.write().await.insert(addr.clone());
        let key = stream
            .peer_addr()
            .map(|sa| peer_identity(&sa))
            .unwrap_or_else(|_| identity_of_addr_str(&addr));
        let state = self.clone();
        tokio::spawn(async move {
            state.handle_connection(stream, key, true).await;
        });
        Ok(())
    }

    /// Resolve DNS seed hostnames via OS resolver and insert discovered `ip:port` endpoints
    /// into `known_addrs` (respecting ban list and self-address exclusion).
    pub async fn resolve_dns_seeds(&self, seeds: &[String], default_port: u16) -> usize {
        let mut added = 0usize;
        for seed in seeds {
            let query = if seed.contains(':') {
                seed.clone()
            } else {
                format!("{seed}:{default_port}")
            };
            if let Ok(addrs) = tokio::net::lookup_host(query).await {
                let mut known = self.known_addrs.write().await;
                let banned = self.banned.read().await;
                for sa in addrs {
                    let s = sa.to_string();
                    let id = peer_identity(&sa);
                    if s != self.listen_addr && !banned.contains(&id) && known.insert(s) {
                        added += 1;
                    }
                }
            }
        }
        added
    }

    /// Dial unconnected `known_addrs` until `MAX_OUTBOUND_PEERS` is reached (respecting `/16` diversity).
    pub async fn dial_known_peers(self: Arc<Self>) -> usize {
        if *self.isolated.read().await {
            return 0;
        }
        let candidates: Vec<String> = self.known_addrs.read().await.iter().cloned().collect();
        let mut dialed = 0usize;
        for addr in candidates {
            let out_cnt = self.peers.read().await.values().filter(|p| p.outbound).count();
            if out_cnt >= MAX_OUTBOUND_PEERS {
                break;
            }
            if self.clone().connect_peer(addr).await.is_ok() {
                dialed += 1;
            }
        }
        dialed
    }

    /// Persist known peer addresses and banned socket identities to disk (survives restarts).
    pub async fn save_peer_state(&self, path: &std::path::Path) -> Result<(), std::io::Error> {
        let state = PersistedPeerState {
            known_addrs: self.known_addrs.read().await.iter().cloned().collect(),
            banned_peers: self.banned.read().await.iter().cloned().collect(),
        };
        if let Some(p) = path.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        std::fs::write(path, serde_json::to_vec_pretty(&state).unwrap())
    }

    /// Load previously persisted peers and bans from disk.
    pub async fn load_peer_state(&self, path: &std::path::Path) -> Result<usize, std::io::Error> {
        if !path.exists() {
            return Ok(0);
        }
        let bytes = std::fs::read(path)?;
        let state: PersistedPeerState = serde_json::from_slice(&bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut banned = self.banned.write().await;
        for b in state.banned_peers {
            banned.insert(b);
        }
        let mut known = self.known_addrs.write().await;
        for a in state.known_addrs {
            if a != self.listen_addr {
                known.insert(a);
            }
        }
        Ok(banned.len())
    }

    /// Toggle network isolation (used for real partition/recovery testing on private testnets).
    pub async fn set_isolated(&self, isolated: bool) {
        *self.isolated.write().await = isolated;
        if isolated {
            // Drop active connections so partition is genuine at TCP layer
            self.peers.write().await.clear();
        }
    }

    pub async fn is_isolated(&self) -> bool {
        *self.isolated.read().await
    }

    pub async fn peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    pub async fn stats(&self) -> NetworkStats {
        let peers_map = self.peers.read().await;
        let scores_map = self.scores.read().await;
        let peers = peers_map
            .values()
            .map(|p| PeerSnapshot {
                addr: p.addr.clone(),
                node_id: p.node_id.clone(),
                tip_height: p.tip_height,
                misbehavior_score: *scores_map.get(&p.key).unwrap_or(&0),
                connected: true,
            })
            .collect::<Vec<_>>();
        NetworkStats {
            node_id: self.node_id.clone(),
            listen_addr: self.listen_addr.clone(),
            isolated: *self.isolated.read().await,
            connected_peers: peers.len(),
            banned_peers: self.banned.read().await.iter().cloned().collect(),
            peers,
            blocks_received: *self.blocks_received.read().await,
            txs_received: *self.txs_received.read().await,
            invalid_messages_rejected: *self.invalid_rejected.read().await,
            bans_total: self.bans_total.load(Ordering::Relaxed),
            throttle_events: self.throttle_events.load(Ordering::Relaxed),
            orphan_syncs_suppressed: self.orphan_syncs_suppressed.load(Ordering::Relaxed),
        }
    }

    pub async fn broadcast_block(&self, block: Block) {
        if *self.isolated.read().await {
            return;
        }
        let msg = NetMessage::NewBlock(block);
        let peers = self.peers.read().await;
        for peer in peers.values() {
            let _ = peer.tx_out.send(msg.clone());
        }
    }

    pub async fn broadcast_tx(&self, tx: Transaction) {
        if *self.isolated.read().await {
            return;
        }
        let msg = NetMessage::NewTx(tx);
        let peers = self.peers.read().await;
        for peer in peers.values() {
            let _ = peer.tx_out.send(msg.clone());
        }
    }

    pub async fn request_sync_from_all(&self) {
        if *self.isolated.read().await {
            return;
        }
        let locators = self.build_block_locators();
        let msg = NetMessage::GetBlocksFrom {
            locator_hashes: locators,
            max_blocks: 256,
        };
        let peers = self.peers.read().await;
        for peer in peers.values() {
            let _ = peer.tx_out.send(msg.clone());
        }
    }

    async fn penalize_peer(&self, peer_key: &str, points: u32, reason: &str) -> bool {
        *self.invalid_rejected.write().await += 1;
        let new_score = {
            let mut scores = self.scores.write().await;
            let entry = scores.entry(peer_key.to_string()).or_insert(0);
            *entry = entry.saturating_add(points);
            *entry
        };
        warn!(
            "Penalized peer {peer_key} (+{points} -> {new_score}/{BAN_THRESHOLD}): {reason}"
        );
        if new_score >= BAN_THRESHOLD {
            if self.banned.write().await.insert(peer_key.to_string()) {
                self.bans_total.fetch_add(1, Ordering::Relaxed);
            }
            self.peers.write().await.remove(peer_key);
            return true;
        }
        false
    }

    fn make_handshake(&self) -> NetMessage {
        let chain = self.chain.lock().unwrap();
        let tip = chain.tip_meta().expect("tip exists");
        NetMessage::Handshake {
            protocol_version: PROTOCOL_VERSION,
            chain_id: self.chain_id,
            node_id: self.node_id.clone(),
            listen_addr: self.listen_addr.clone(),
            tip_height: tip.height,
            tip_hash: tip.hash,
            cum_work: tip.cum_work.to_string(),
        }
    }

    fn build_block_locators(&self) -> Vec<Hash256> {
        let chain = self.chain.lock().unwrap();
        let tip_h = chain.tip_meta().map(|m| m.height).unwrap_or(0);
        let mut locators = Vec::new();
        let mut h = tip_h;
        let mut step = 1u64;
        let mut count = 0usize;
        loop {
            if let Ok(Some(hash)) = chain.storage.get_main_hash_by_height(h) {
                locators.push(hash);
            }
            if h == 0 {
                break;
            }
            if count > 10 {
                step *= 2;
            }
            h = h.saturating_sub(step);
            count += 1;
        }
        locators
    }

    async fn handle_connection(self: Arc<Self>, stream: TcpStream, peer_key: String, outbound: bool) {
        if *self.isolated.read().await || self.banned.read().await.contains(&peer_key) {
            return;
        }

        let (mut reader, mut writer) = stream.into_split();
        let (tx_out, mut rx_out) = mpsc::unbounded_channel::<NetMessage>();
        let chain_id = self.chain_id;

        // Send initial handshake immediately
        let _ = tx_out.send(self.make_handshake());

        let write_task = tokio::spawn(async move {
            let mut ping_iv = tokio::time::interval(std::time::Duration::from_secs(30));
            ping_iv.tick().await;
            let mut ping_nonce = 1u64;
            loop {
                tokio::select! {
                    maybe_msg = rx_out.recv() => {
                        match maybe_msg {
                            Some(msg) => {
                                if write_frame_compact(&mut writer, chain_id, &msg).await.is_err() {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    _ = ping_iv.tick() => {
                        ping_nonce = ping_nonce.wrapping_add(1);
                        if write_frame_compact(&mut writer, chain_id, &NetMessage::Ping(ping_nonce)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let registered_key = peer_key.clone();
        let mut bucket = TokenBucket::new(BUCKET_CAPACITY, BUCKET_REFILL_PER_SEC);
        let mut last_orphan_sync: Option<Instant> = None;
        let mut handshaked = false;

        loop {
            if *self.isolated.read().await {
                break;
            }
            let read_timeout = std::time::Duration::from_secs(if handshaked {
                IDLE_READ_TIMEOUT_SECS
            } else {
                HANDSHAKE_TIMEOUT_SECS
            });
            let frame_res = match tokio::time::timeout(read_timeout, read_frame(&mut reader, chain_id)).await {
                Ok(r) => r,
                Err(_) => {
                    warn!("Peer {registered_key} timed out (handshaked={handshaked}); closing");
                    break;
                }
            };
            match frame_res {
                Ok(msg) => {
                    if !bucket.take() {
                        self.throttle_events.fetch_add(1, Ordering::Relaxed);
                        if self
                            .penalize_peer(&registered_key, BUCKET_EXCEEDED_PENALTY, "message rate limit exceeded")
                            .await
                        {
                            break;
                        }
                        continue;
                    }
                    match msg {
                    NetMessage::Handshake {
                        protocol_version,
                        chain_id: remote_cid,
                        node_id,
                        listen_addr,
                        tip_height,
                        cum_work,
                        ..
                    } => {
                        if protocol_version != PROTOCOL_VERSION || remote_cid != self.chain_id {
                            self.penalize_peer(
                                &registered_key,
                                BAN_THRESHOLD,
                                "incompatible protocol version or chain_id",
                            )
                            .await;
                            break;
                        }
                        if node_id == self.node_id {
                            break; // Connected to self
                        }
                        if !listen_addr.is_empty() {
                            self.known_addrs.write().await.insert(listen_addr.clone());
                        }
                        self.peers.write().await.insert(
                            registered_key.clone(),
                            ActivePeer {
                                key: registered_key.clone(),
                                addr: listen_addr.clone(),
                                node_id,
                                tip_height,
                                outbound,
                                tx_out: tx_out.clone(),
                            },
                        );

                        handshaked = true;
                        // Trigger IBD sync if peer has strictly more cumulative work
                        let local_work = self
                            .chain
                            .lock()
                            .unwrap()
                            .tip_meta()
                            .map(|m| m.cum_work)
                            .unwrap_or(0);
                        let remote_work = cum_work.parse::<u128>().unwrap_or(0);
                        if remote_work > local_work {
                            let _ = tx_out.send(NetMessage::GetBlocksFrom {
                                locator_hashes: self.build_block_locators(),
                                max_blocks: 256,
                            });
                        }
                        let _ = tx_out.send(NetMessage::GetPeers);
                    }
                    NetMessage::GetPeers => {
                        let addrs: Vec<String> =
                            self.known_addrs.read().await.iter().cloned().collect();
                        let _ = tx_out.send(NetMessage::Peers(addrs));
                    }
                    NetMessage::Peers(addrs) => {
                        // Cap imported addresses per message to limit peer-table Sybil flooding
                        for a in addrs.into_iter().take(16) {
                            if a != self.listen_addr {
                                self.known_addrs.write().await.insert(a);
                            }
                        }
                    }
                    NetMessage::GetHeaders {
                        locator_hashes,
                        max_headers,
                    } => {
                        let cap = max_headers.min(512);
                        let headers = {
                            let chain = self.chain.lock().unwrap();
                            let mut start_h = 1u64;
                            for lh in &locator_hashes {
                                if let Ok(Some(meta)) = chain.storage.get_block_meta(lh) {
                                    if meta.is_main_chain {
                                        start_h = meta.height + 1;
                                        break;
                                    }
                                }
                            }
                            let tip_h = chain.tip_meta().map(|m| m.height).unwrap_or(0);
                            let mut out = Vec::new();
                            let mut h = start_h;
                            while h <= tip_h && out.len() < cap {
                                if let Ok(Some(blk)) = chain.storage.get_main_block_by_height(h) {
                                    out.push(blk.header);
                                }
                                h += 1;
                            }
                            out
                        };
                        if !headers.is_empty() {
                            let _ = tx_out.send(NetMessage::Headers(headers));
                        }
                    }
                    NetMessage::Headers(headers) => {
                        // Headers-first verification: validate contiguous linkage & cumulative work before requesting bodies
                        let mut valid_chain = !headers.is_empty();
                        let mut prev_h: Option<Hash256> = None;
                        let mut prev_height: Option<u64> = None;
                        let mut added_work: u128 = 0;
                        for hdr in &headers {
                            let w = meridian_pow::block_work(hdr.bits);
                            if w == 0 {
                                valid_chain = false;
                                break;
                            }
                            if let (Some(ph), Some(phe)) = (prev_h, prev_height) {
                                if hdr.prev_hash != ph || hdr.height != phe + 1 {
                                    valid_chain = false;
                                    break;
                                }
                            }
                            added_work = added_work.saturating_add(w);
                            prev_h = Some(hdr.block_hash());
                            prev_height = Some(hdr.height);
                        }
                        if !valid_chain {
                            if self
                                .penalize_peer(&registered_key, 50, "invalid or disconnected Headers batch")
                                .await
                            {
                                break;
                            }
                        } else {
                            let should_fetch = {
                                let chain = self.chain.lock().unwrap();
                                let anchor = chain.storage.get_block_meta(&headers[0].prev_hash).ok().flatten();
                                let tip_work = chain.tip_meta().map(|m| m.cum_work).unwrap_or(0);
                                anchor.map(|a| a.cum_work.saturating_add(added_work) > tip_work).unwrap_or(false)
                            };
                            if should_fetch {
                                let _ = tx_out.send(NetMessage::GetBlocksFrom {
                                    locator_hashes: self.build_block_locators(),
                                    max_blocks: 256,
                                });
                            }
                        }
                    }
                    NetMessage::GetBlocksFrom {
                        locator_hashes,
                        max_blocks,
                    } => {
                        let cap = max_blocks.min(256);
                        let blocks_to_send = {
                            let chain = self.chain.lock().unwrap();
                            let mut start_h = 1u64;
                            for lh in &locator_hashes {
                                if let Ok(Some(meta)) = chain.storage.get_block_meta(lh) {
                                    if meta.is_main_chain {
                                        start_h = meta.height + 1;
                                        break;
                                    }
                                }
                            }
                            let tip_h = chain.tip_meta().map(|m| m.height).unwrap_or(0);
                            let mut out = Vec::new();
                            let mut used = 32usize;
                            let mut h = start_h;
                            while h <= tip_h && out.len() < cap {
                                if let Ok(Some(blk)) = chain.storage.get_main_block_by_height(h) {
                                    let est = serde_json::to_vec(&blk).map(|v| v.len() + 1).unwrap_or(usize::MAX);
                                    if !out.is_empty() && used.saturating_add(est) > MAX_BLOCKS_BATCH_WIRE_BYTES {
                                        break;
                                    }
                                    used = used.saturating_add(est);
                                    out.push(blk);
                                }
                                h += 1;
                            }
                            out
                        };
                        if !blocks_to_send.is_empty() {
                            let _ = tx_out.send(NetMessage::Blocks(blocks_to_send));
                        }
                    }
                    NetMessage::Blocks(blocks) => {
                        let batch_len = blocks.len();
                        let mut progressed = false;
                        let mut last_accepted: Option<Hash256> = None;
                        let mut last_dup: Option<Hash256> = None;
                        for blk in blocks {
                            *self.blocks_received.write().await += 1;
                            let res = self.chain.lock().unwrap().submit_block_from(
                                blk,
                                meridian_core::Blockchain::now_unix_secs(),
                                Some(&registered_key),
                            );
                            match res {
                                Ok(acc) => {
                                    progressed = true;
                                    last_accepted = Some(acc.block_hash);
                                    if let Some(p) = self.peers.write().await.get_mut(&registered_key)
                                    {
                                        p.tip_height = p.tip_height.max(acc.height);
                                    }
                                }
                                Err(meridian_core::ChainError::DuplicateBlock(h)) => {
                                    last_dup = Some(h);
                                }
                                Err(meridian_core::ChainError::Consensus(
                                    meridian_core::ConsensusError::UnknownParent(_),
                                )) => {
                                    // A contiguous sync batch never yields an unknown parent.
                                    if self
                                        .penalize_peer(
                                            &registered_key,
                                            ORPHAN_IN_SYNC_PENALTY,
                                            "unknown-parent block inside sync batch",
                                        )
                                        .await
                                    {
                                        break;
                                    }
                                }
                                Err(meridian_core::ChainError::Consensus(
                                    meridian_core::ConsensusError::OrphanRejected(r),
                                )) => {
                                    if self
                                        .penalize_peer(&registered_key, ORPHAN_REJECTED_PENALTY, &r)
                                        .await
                                    {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    if self
                                        .penalize_peer(
                                            &registered_key,
                                            50,
                                            &format!("invalid synced block: {e}"),
                                        )
                                        .await
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                        // Advance deep side-chain sync past one 256-block batch by prepending the
                        // last accepted (or full-batch duplicate side-chain) hash to locators.
                        let cursor = last_accepted.or_else(|| {
                            if batch_len >= 64 {
                                last_dup
                            } else {
                                None
                            }
                        });
                        if progressed || cursor.is_some() {
                            let mut locators = self.build_block_locators();
                            if let Some(h) = cursor {
                                if !locators.contains(&h) {
                                    locators.insert(0, h);
                                }
                            }
                            if progressed || locators.first() == cursor.as_ref() {
                                let _ = tx_out.send(NetMessage::GetBlocksFrom {
                                    locator_hashes: locators,
                                    max_blocks: 256,
                                });
                            }
                        }
                    }
                    NetMessage::NewBlock(blk) => {
                        *self.blocks_received.write().await += 1;
                        let height = blk.header.height;
                        let res = self.chain.lock().unwrap().submit_block_from(
                            blk.clone(),
                            meridian_core::Blockchain::now_unix_secs(),
                            Some(&registered_key),
                        );
                        match res {
                            Ok(acc) => {
                                debug!(
                                    "Accepted P2P block #{} ({}) reorg={}",
                                    acc.height, acc.block_hash, acc.reorg_occurred
                                );
                                if let Some(p) = self.peers.write().await.get_mut(&registered_key) {
                                    p.tip_height = p.tip_height.max(height);
                                }
                                // Relay to other peers
                                let peers = self.peers.read().await;
                                for (k, peer) in peers.iter() {
                                    if k != &registered_key {
                                        let _ = peer.tx_out.send(NetMessage::NewBlock(blk.clone()));
                                    }
                                }
                            }
                            Err(meridian_core::ChainError::DuplicateBlock(_)) => {}
                            Err(meridian_core::ChainError::Consensus(
                                meridian_core::ConsensusError::UnknownParent(_),
                            )) => {
                                // Missing ancestor (buffered as orphan): request catch-up, rate-limited.
                                let due = last_orphan_sync.map_or(true, |t| {
                                    t.elapsed().as_millis() >= ORPHAN_SYNC_MIN_INTERVAL_MS
                                });
                                if due {
                                    last_orphan_sync = Some(Instant::now());
                                    let _ = tx_out.send(NetMessage::GetBlocksFrom {
                                        locator_hashes: self.build_block_locators(),
                                        max_blocks: 256,
                                    });
                                } else {
                                    self.orphan_syncs_suppressed.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(meridian_core::ChainError::Consensus(
                                meridian_core::ConsensusError::OrphanRejected(r),
                            )) => {
                                if r.contains("ahead of tip") {
                                    // Peer is ahead of our tip (e.g. deep catch-up): request sync instead of banning.
                                    let due = last_orphan_sync.map_or(true, |t| {
                                        t.elapsed().as_millis() >= ORPHAN_SYNC_MIN_INTERVAL_MS
                                    });
                                    if due {
                                        last_orphan_sync = Some(Instant::now());
                                        let _ = tx_out.send(NetMessage::GetBlocksFrom {
                                            locator_hashes: self.build_block_locators(),
                                            max_blocks: 256,
                                        });
                                    } else {
                                        self.orphan_syncs_suppressed.fetch_add(1, Ordering::Relaxed);
                                    }
                                } else if self
                                    .penalize_peer(&registered_key, ORPHAN_REJECTED_PENALTY, &r)
                                    .await
                                {
                                    break;
                                }
                            }
                            Err(e) => {
                                if self
                                    .penalize_peer(
                                        &registered_key,
                                        50,
                                        &format!("invalid gossip block: {e}"),
                                    )
                                    .await
                                {
                                    break;
                                }
                            }
                        }
                    }
                    NetMessage::NewTx(tx) => {
                        *self.txs_received.write().await += 1;
                        let res = self.chain.lock().unwrap().submit_transaction(tx.clone());
                        match res {
                            Ok(_) => {
                                let peers = self.peers.read().await;
                                for (k, peer) in peers.iter() {
                                    if k != &registered_key {
                                        let _ = peer.tx_out.send(NetMessage::NewTx(tx.clone()));
                                    }
                                }
                            }
                            Err(meridian_core::ChainError::Mempool(ref s))
                                if s.contains("already in mempool") => {}
                            Err(e) => {
                                if self
                                    .penalize_peer(
                                        &registered_key,
                                        20,
                                        &format!("invalid gossip tx: {e}"),
                                    )
                                    .await
                                {
                                    break;
                                }
                            }
                        }
                    }
                    NetMessage::Ping(n) => {
                        let _ = tx_out.send(NetMessage::Pong(n));
                    }
                    NetMessage::Pong(_) => {}
                    }
                }
                Err(WireError::Io(_)) => break,
                Err(e) => {
                    self.penalize_peer(&registered_key, BAN_THRESHOLD, &format!("wire error: {e}"))
                        .await;
                    break;
                }
            }
        }

        self.peers.write().await.remove(&registered_key);
        write_task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn token_bucket_bursts_then_throttles_then_refills() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(200.0, 50.0);
        b.last = t0;
        let ok = (0..300).filter(|_| b.take_at(t0)).count();
        assert_eq!(ok, 200);
        assert!(!b.take_at(t0));
        assert!(b.take_at(t0 + Duration::from_millis(100))); // 5 tokens refilled
    }

    #[test]
    fn identity_ignores_ephemeral_port_for_remote_ips_only() {
        let a: std::net::SocketAddr = "203.0.113.9:1111".parse().unwrap();
        let b: std::net::SocketAddr = "203.0.113.9:2222".parse().unwrap();
        assert_eq!(peer_identity(&a), peer_identity(&b));
        let l1: std::net::SocketAddr = "127.0.0.1:1111".parse().unwrap();
        let l2: std::net::SocketAddr = "127.0.0.1:2222".parse().unwrap();
        assert_ne!(peer_identity(&l1), peer_identity(&l2));
    }

    #[test]
    fn pq_ibd_batch_stays_under_max_frame_bytes() {
        use meridian_core::{BlockHeader, Transaction};
        use meridian_crypto::Network;
        // Build 3 large ~1.8 MB blocks (simulating full Hybrid PQ blocks)
        let big_memo = "A".repeat(1_800_000);
        let mk = |h: u64| Block {
            header: BlockHeader {
                version: BlockHeader::BASE_VERSION,
                height: h,
                prev_hash: Hash256::ZERO,
                merkle_root: Hash256::ZERO,
                witness_root: Hash256::ZERO,
                timestamp: 1_767_225_600 + h,
                bits: 0x200f_ffff,
                nonce: h,
                pow_algo: 3,
                aux_proof_hex: String::new(),
            },
            transactions: vec![Transaction::new_coinbase(Network::Testnet, h, 0, None, h, big_memo.clone())],
        };
        let batch = pack_blocks_for_wire([mk(1), mk(2), mk(3)], MAX_BLOCKS_BATCH_WIRE_BYTES);
        assert_eq!(batch.len(), 2, "two 1.8 MB blocks fit under 3.93 MiB; third must paginate");
        let wire_len = serde_json::to_vec(&NetMessage::Blocks(batch)).unwrap().len();
        assert!(wire_len <= MAX_FRAME_BYTES, "wire_len {wire_len} must be <= {MAX_FRAME_BYTES}");
    }

    #[tokio::test]
    async fn compact_binary_frame_halves_pq_wire_size_and_roundtrips() {
        use meridian_core::{Transaction, TxInput, TxOutput, OutPoint};
        use meridian_crypto::{HybridPqKeypair, Network};
        let kp = HybridPqKeypair::generate().unwrap();
        let addr = meridian_crypto::Address::from_hybrid_pq_pubkeys(
            Network::Testnet,
            &kp.ed25519.public_key_bytes(),
            &kp.mldsa_pk,
        );
        let mut tx = Transaction {
            version: Transaction::VERSION_V2_BINARY_WITNESS,
            chain_id: Network::Testnet.chain_id(),
            inputs: vec![TxInput { prevout: OutPoint { txid: Hash256::ZERO, vout: 0 }, sequence: 0 }],
            outputs: vec![TxOutput { amount: 1000, recipient: addr }],
            lock_time: 0,
            witnesses: vec![],
        };
        tx.sign_hybrid_pq(&[&kp]).unwrap();
        let msg = NetMessage::NewTx(tx.clone());
        let json_len = serde_json::to_vec(&msg).unwrap().len();
        let mut buf: Vec<u8> = Vec::new();
        let compact_len = write_frame_compact(&mut buf, Network::Testnet.chain_id(), &msg).await.unwrap();
        assert!(compact_len * 100 < json_len * 55, "compact {compact_len} should be ~2x smaller than json {json_len}");
        let mut cursor = std::io::Cursor::new(buf);
        let decoded = read_frame(&mut cursor, Network::Testnet.chain_id()).await.unwrap();
        match decoded {
            NetMessage::NewTx(dt) => {
                assert_eq!(dt.txid(), tx.txid());
                assert_eq!(dt.wtxid(), tx.wtxid());
            }
            _ => panic!("expected NewTx"),
        }
    }

    #[test]
    fn subnet16_enforces_diversity_for_public_ipv4_and_skips_loopback() {
        assert_eq!(ipv4_subnet16("203.0.113.10:19400"), Some((203, 0)));
        assert_eq!(ipv4_subnet16("203.0.200.99:19400"), Some((203, 0)));
        assert_ne!(ipv4_subnet16("203.0.113.10:19400"), ipv4_subnet16("198.51.100.1:19400"));
        assert_eq!(ipv4_subnet16("127.0.0.1:19401"), None);
    }

    #[tokio::test]
    async fn peer_ban_state_persists_across_restarts_and_headers_first_syncs() {
        use meridian_core::ChainParams;
        use meridian_crypto::{Keypair, Network};
        use meridian_pow::{mine_nonce, PowAlgorithm};

        let chain1 = Arc::new(Mutex::new(Blockchain::open_in_memory(ChainParams::fast_test()).unwrap()));
        // Mine 3 blocks on node 1
        {
            let mut c = chain1.lock().unwrap();
            let addr = Keypair::generate().address(Network::Testnet);
            for i in 0..3u64 {
                let mut tpl = c.build_block_template(addr.clone(), PowAlgorithm::Hybrid, 0, i).unwrap();
                let dag = c.get_or_build_dag(tpl.header.height).unwrap();
                let res = mine_nonce(PowAlgorithm::Hybrid, &tpl.header.pow_commitment(), tpl.header.bits, &dag, &c.params.pow_config, 0, 1_000_000, None).unwrap();
                tpl.header.nonce = res.nonce;
                c.submit_block(tpl).unwrap();
            }
        }
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = l.local_addr().unwrap().to_string();
        drop(l);
        let p1 = P2pState::new("hdr-n1".into(), addr1.clone(), chain1.clone());
        p1.clone().start_listener().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;

        // Test headers-first GetHeaders -> Headers round-trip over live TCP
        let mut s = TcpStream::connect(&addr1).await.unwrap();
        let cid = Network::Testnet.chain_id();
        let _ = read_frame(&mut s, cid).await.unwrap(); // server Handshake
        let hs = NetMessage::Handshake {
            protocol_version: PROTOCOL_VERSION,
            chain_id: cid,
            node_id: "hdr-client".into(),
            listen_addr: "127.0.0.1:59991".into(),
            tip_height: 0,
            tip_hash: Hash256::ZERO,
            cum_work: "0".into(),
        };
        write_frame(&mut s, cid, &hs).await.unwrap();
        let _ = read_frame(&mut s, cid).await.unwrap(); // GetPeers
        let ghash = chain1.lock().unwrap().genesis_hash().unwrap();
        write_frame(&mut s, cid, &NetMessage::GetHeaders { locator_hashes: vec![ghash], max_headers: 10 }).await.unwrap();
        match read_frame(&mut s, cid).await.unwrap() {
            NetMessage::Headers(hdrs) => assert_eq!(hdrs.len(), 3),
            other => panic!("expected Headers(3), got {other:?}"),
        }

        // Test ban persistence across restart
        p1.penalize_peer("203.0.113.55", BAN_THRESHOLD, "test-ban").await;
        let state_file = std::env::temp_dir().join(format!("mrd_peer_state_{}.json", std::process::id()));
        p1.save_peer_state(&state_file).await.unwrap();

        let chain2 = Arc::new(Mutex::new(Blockchain::open_in_memory(ChainParams::fast_test()).unwrap()));
        let p2 = P2pState::new("hdr-n2".into(), "127.0.0.1:0".into(), chain2);
        let loaded = p2.load_peer_state(&state_file).await.unwrap();
        assert_eq!(loaded, 1);
        assert!(p2.stats().await.banned_peers.iter().any(|b| b == "203.0.113.55"));
        let _ = std::fs::remove_file(&state_file);
    }

    #[tokio::test]
    async fn dns_seed_resolution_populates_known_addrs() {
        let chain = Arc::new(Mutex::new(Blockchain::open_in_memory(meridian_core::ChainParams::fast_test()).unwrap()));
        let p = P2pState::new("dns-test".into(), "127.0.0.1:19999".into(), chain);
        let added = p.resolve_dns_seeds(&["localhost".to_string()], 19401).await;
        assert!(added >= 1, "localhost DNS seed must resolve at least 1 address");
    }

    #[tokio::test]
    async fn deep_fork_over_256_blocks_syncs_and_matches_utxo_state() {
        use meridian_core::ChainParams;
        use meridian_crypto::{Keypair, Network};
        use meridian_pow::{mine_nonce, PowAlgorithm};

        let chain_a = Arc::new(Mutex::new(Blockchain::open_in_memory(ChainParams::fast_test()).unwrap()));
        let chain_b = Arc::new(Mutex::new(Blockchain::open_in_memory(ChainParams::fast_test()).unwrap()));

        let shared_addr = Keypair::generate().address(Network::Testnet);
        let addr_a = Keypair::generate().address(Network::Testnet);
        let addr_b = Keypair::generate().address(Network::Testnet);

        let now = Blockchain::now_unix_secs();
        let step = chain_a.lock().unwrap().params.target_block_time_secs.max(1);
        // Anchor block 1 in the past so height 281 lands right around `now` (never future-dated during P2P sync)
        // and LWMA sees steady target_block_time_secs spacing (no artificial difficulty spike).
        let base_ts = now.saturating_sub(300 * step);

        // Mine 1 shared block above genesis so both nodes share a common ancestor at height 1.
        let shared_block = {
            let mut ca = chain_a.lock().unwrap();
            let ts = base_ts;
            let mut tpl = ca.build_block_template(shared_addr.clone(), PowAlgorithm::Hybrid, 0, 1).unwrap();
            tpl.header.timestamp = ts;
            let dag = ca.get_or_build_dag(tpl.header.height).unwrap();
            let res = mine_nonce(PowAlgorithm::Hybrid, &tpl.header.pow_commitment(), tpl.header.bits, &dag, &ca.params.pow_config, 0, 1_000_000, None).unwrap();
            tpl.header.nonce = res.nonce;
            ca.submit_block_with_time(tpl.clone(), now).unwrap();
            tpl
        };
        chain_b.lock().unwrap().submit_block_with_time(shared_block, now).unwrap();

        // Mine a 265-block lighter fork on node A (height 266) and a 280-block heavier fork on node B (height 281).
        // Both forks exceed the 256-block GetBlocksFrom batch window, exercising multi-batch side-chain sync + deep reorg.
        {
            let mut ca = chain_a.lock().unwrap();
            for i in 0..265u64 {
                let ts = base_ts + (i + 1) * step;
                let mut tpl = ca.build_block_template(addr_a.clone(), PowAlgorithm::Hybrid, 0, 1000 + i).unwrap();
                tpl.header.timestamp = ts;
                let dag = ca.get_or_build_dag(tpl.header.height).unwrap();
                let res = mine_nonce(PowAlgorithm::Hybrid, &tpl.header.pow_commitment(), tpl.header.bits, &dag, &ca.params.pow_config, 0, 1_000_000, None).unwrap();
                tpl.header.nonce = res.nonce;
                ca.submit_block_with_time(tpl, now).unwrap();
            }
        }
        {
            let mut cb = chain_b.lock().unwrap();
            for i in 0..280u64 {
                let ts = base_ts + (i + 1) * step;
                let mut tpl = cb.build_block_template(addr_b.clone(), PowAlgorithm::Hybrid, 0, 2000 + i).unwrap();
                tpl.header.timestamp = ts;
                let dag = cb.get_or_build_dag(tpl.header.height).unwrap();
                let res = mine_nonce(PowAlgorithm::Hybrid, &tpl.header.pow_commitment(), tpl.header.bits, &dag, &cb.params.pow_config, 0, 1_000_000, None).unwrap();
                tpl.header.nonce = res.nonce;
                cb.submit_block_with_time(tpl, now).unwrap();
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b_p2p = listener.local_addr().unwrap().to_string();
        drop(listener);

        let p2p_b = P2pState::new("deep-fork-b".into(), addr_b_p2p.clone(), chain_b.clone());
        p2p_b.clone().start_listener().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;

        let p2p_a = P2pState::new("deep-fork-a".into(), "127.0.0.1:0".into(), chain_a.clone());
        p2p_a.clone().connect_peer(addr_b_p2p).await.unwrap();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let h_a = chain_a.lock().unwrap().tip_meta().unwrap().height;
            if h_a == 281 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "node A stalled during >256-block fork recovery at height {h_a} (expected 281)"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        let (tip_a, utxos_a, supply_a, reorgs_a) = {
            let ca = chain_a.lock().unwrap();
            (
                ca.tip_meta().unwrap(),
                ca.storage.all_utxos().unwrap(),
                ca.storage.total_utxo_supply().unwrap(),
                ca.storage.get_reorg_count().unwrap(),
            )
        };
        let (tip_b, utxos_b, supply_b) = {
            let cb = chain_b.lock().unwrap();
            (
                cb.tip_meta().unwrap(),
                cb.storage.all_utxos().unwrap(),
                cb.storage.total_utxo_supply().unwrap(),
            )
        };

        // Header/tip agreement
        assert_eq!(tip_a.height, 281);
        assert_eq!(tip_a.hash, tip_b.hash, "tip hashes must match after deep fork recovery");
        assert_eq!(tip_a.cum_work, tip_b.cum_work);
        assert!(reorgs_a >= 1, "node A must record at least one reorg");

        // Complete UTXO-state agreement (independent of header agreement)
        assert_eq!(supply_a, supply_b, "total UTXO supply must match bit-for-bit");
        assert_eq!(utxos_a, utxos_b, "complete UTXO sets must match bit-for-bit");
        let addr_a_str = addr_a.encode();
        assert!(
            !utxos_a.iter().any(|u| u.3 == addr_a_str),
            "no orphaned-fork UTXOs may remain after deep reorg"
        );
        assert!(p2p_a.stats().await.banned_peers.is_empty(), "node A must not ban peer during deep sync");
        assert!(p2p_b.stats().await.banned_peers.is_empty(), "node B must not ban peer during deep sync");
    }
}
