pub mod protocol;

pub use protocol::{read_frame, write_frame, NetMessage, WireError, MAX_FRAME_BYTES, PROTOCOL_VERSION};

use meridian_core::{Block, Blockchain, Transaction};
use meridian_crypto::Hash256;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

pub const BAN_THRESHOLD: u32 = 100;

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
}

struct ActivePeer {
    addr: String,
    node_id: String,
    tip_height: u64,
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
}

impl P2pState {
    pub fn new(
        node_id: String,
        listen_addr: String,
        chain: Arc<Mutex<Blockchain>>,
    ) -> Arc<Self> {
        let chain_id = chain.lock().unwrap().params.network.chain_id();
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
                        let peer_key = peer_sock.to_string();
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
        if self.banned.read().await.contains(&addr) {
            return Err(format!("peer {addr} is banned"));
        }
        if *self.isolated.read().await {
            return Err("node is currently network-isolated".into());
        }
        if self.peers.read().await.contains_key(&addr) {
            return Ok(());
        }
        let stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("failed to dial {addr}: {e}"))?;
        self.known_addrs.write().await.insert(addr.clone());
        let state = self.clone();
        tokio::spawn(async move {
            state.handle_connection(stream, addr, true).await;
        });
        Ok(())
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

    pub async fn stats(&self) -> NetworkStats {
        let peers_map = self.peers.read().await;
        let scores_map = self.scores.read().await;
        let peers = peers_map
            .values()
            .map(|p| PeerSnapshot {
                addr: p.addr.clone(),
                node_id: p.node_id.clone(),
                tip_height: p.tip_height,
                misbehavior_score: *scores_map.get(&p.addr).unwrap_or(&0),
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
        let mut scores = self.scores.write().await;
        let entry = scores.entry(peer_key.to_string()).or_insert(0);
        *entry = entry.saturating_add(points);
        warn!(
            "Penalized peer {peer_key} (+{points} -> {entry}/{BAN_THRESHOLD}): {reason}"
        );
        if *entry >= BAN_THRESHOLD {
            self.banned.write().await.insert(peer_key.to_string());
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

    async fn handle_connection(self: Arc<Self>, stream: TcpStream, peer_key: String, _outbound: bool) {
        if *self.isolated.read().await || self.banned.read().await.contains(&peer_key) {
            return;
        }

        let (mut reader, mut writer) = stream.into_split();
        let (tx_out, mut rx_out) = mpsc::unbounded_channel::<NetMessage>();
        let chain_id = self.chain_id;

        // Send initial handshake immediately
        let _ = tx_out.send(self.make_handshake());

        let write_task = tokio::spawn(async move {
            while let Some(msg) = rx_out.recv().await {
                if write_frame(&mut writer, chain_id, &msg).await.is_err() {
                    break;
                }
            }
        });

        let mut registered_key = peer_key.clone();

        loop {
            if *self.isolated.read().await {
                break;
            }
            match read_frame(&mut reader, chain_id).await {
                Ok(msg) => match msg {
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
                            registered_key = listen_addr.clone();
                            self.known_addrs.write().await.insert(listen_addr.clone());
                        }
                        self.peers.write().await.insert(
                            registered_key.clone(),
                            ActivePeer {
                                addr: registered_key.clone(),
                                node_id,
                                tip_height,
                                tx_out: tx_out.clone(),
                            },
                        );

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
                            let mut h = start_h;
                            while h <= tip_h && out.len() < cap {
                                if let Ok(Some(blk)) = chain.storage.get_main_block_by_height(h) {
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
                        let mut progressed = false;
                        for blk in blocks {
                            *self.blocks_received.write().await += 1;
                            let res = self.chain.lock().unwrap().submit_block(blk);
                            match res {
                                Ok(acc) => {
                                    progressed = true;
                                    if let Some(p) = self.peers.write().await.get_mut(&registered_key)
                                    {
                                        p.tip_height = p.tip_height.max(acc.height);
                                    }
                                }
                                Err(meridian_core::ChainError::DuplicateBlock(_)) => {}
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
                        if progressed {
                            // Continue pulling if peer still ahead
                            let _ = tx_out.send(NetMessage::GetBlocksFrom {
                                locator_hashes: self.build_block_locators(),
                                max_blocks: 256,
                            });
                        }
                    }
                    NetMessage::NewBlock(blk) => {
                        *self.blocks_received.write().await += 1;
                        let height = blk.header.height;
                        let res = self.chain.lock().unwrap().submit_block(blk.clone());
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
                                // Missing ancestor: request catch-up sync!
                                let _ = tx_out.send(NetMessage::GetBlocksFrom {
                                    locator_hashes: self.build_block_locators(),
                                    max_blocks: 256,
                                });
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
                },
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
