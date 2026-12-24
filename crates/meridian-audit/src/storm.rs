//! Header/block-storm and orphan-flood benchmark (in-process classes + live TCP scenarios).
use crate::common::*;
use meridian_core::{Block, Blockchain, ChainParams};
use meridian_crypto::{hash_domain, Hash256, Keypair, Network};
use meridian_net::{write_frame, NetMessage, P2pState, PROTOCOL_VERSION};
use meridian_pow::{evaluate_pow, hash_meets_target, PowAlgorithm};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

fn timed<F: FnMut() -> bool>(n: usize, mut f: F) -> (Dist, usize) {
    let mut v = Vec::with_capacity(n);
    let mut rejected = 0;
    for _ in 0..n {
        let t = Instant::now();
        if f() {
            rejected += 1;
        }
        v.push(t.elapsed().as_secs_f64() * 1e6);
    }
    (dist(v), rejected)
}

fn build_chain() -> (Blockchain, Vec<Block>) {
    let mut chain = Blockchain::open_in_memory(ChainParams::fast_test()).unwrap();
    let addr = Keypair::generate().address(Network::Testnet);
    let mut blocks = vec![];
    for i in 0..3 {
        let tpl = chain.build_block_template(addr.clone(), PowAlgorithm::Hybrid, 0, i).unwrap();
        let b = mine_block(&mut chain, tpl);
        chain.submit_block(b.clone()).unwrap();
        blocks.push(b);
    }
    (chain, blocks)
}

fn class_costs() -> serde_json::Value {
    let (mut chain, blocks) = build_chain();
    let n = 2000;
    let now = Blockchain::now_unix_secs();
    let tip = blocks[2].clone();
    let mut res = serde_json::Map::new();
    let builds0 = chain.dag_builds();

    // duplicate
    let (d, r) = timed(n, || chain.submit_block_with_time(tip.clone(), now).is_err());
    res.insert("duplicate".into(), json!({"dist_us": d, "rejected": r}));

    // empty block (context-free precheck)
    let mut empty = tip.clone();
    empty.header.prev_hash = tip.hash();
    empty.header.height = 4;
    empty.transactions.clear();
    let (d, r) = timed(n, || chain.submit_block_with_time(empty.clone(), now).is_err());
    res.insert("precheck_empty_block".into(), json!({"dist_us": d, "rejected": r}));

    // bits outside permitted range
    let mut badbits = tip.clone();
    badbits.header.prev_hash = tip.hash();
    badbits.header.height = 4;
    badbits.header.bits = 0x2100_ffff;
    let (d, r) = timed(n, || chain.submit_block_with_time(badbits.clone(), now).is_err());
    res.insert("precheck_bits_out_of_range".into(), json!({"dist_us": d, "rejected": r}));

    // known parent, absurd height (old code: DAG build before height check)
    let mut far = tip.clone();
    far.header.prev_hash = tip.hash();
    far.header.height = 9_000_000;
    let (d, r) = timed(n, || chain.submit_block_with_time(far.clone(), now).is_err());
    res.insert("known_parent_far_height".into(), json!({"dist_us": d, "rejected": r}));

    // known parent, wrong bits (LWMA check, no DAG/PoW)
    let mut wrongbits = tip.clone();
    wrongbits.header.prev_hash = tip.hash();
    wrongbits.header.height = 4;
    wrongbits.header.bits = 0x1f0f_ffff;
    wrongbits.header.timestamp = now;
    let (d, r) = timed(n, || chain.submit_block_with_time(wrongbits.clone(), now).is_err());
    res.insert("known_parent_wrong_bits".into(), json!({"dist_us": d, "rejected": r}));

    // unknown-parent orphans from rotating peers (bounded pool)
    let mut i = 0u64;
    let (d, r) = timed(n, || {
        i += 1;
        let mut o = tip.clone();
        o.header.prev_hash = hash_domain("storm/orphan", &i.to_le_bytes());
        o.header.height = 4;
        chain.submit_block_from(o, now, Some(&format!("peer{}", i % 500))).is_err()
    });
    let (ob, obytes, oev, oref) = chain.orphan_stats();
    res.insert("orphan_unknown_parent".into(), json!({"dist_us": d, "rejected": r,
        "pool_blocks": ob, "pool_bytes": obytes, "evicted": oev, "refused": oref}));

    // forged PoW: valid context, nonce fails target => pays exactly one PoW evaluation
    let tpl = chain
        .build_block_template(Keypair::generate().address(Network::Testnet), PowAlgorithm::Hybrid, 0, 99)
        .unwrap();
    let dag = chain.get_or_build_dag(tpl.header.height).unwrap();
    let commit = tpl.header.pow_commitment();
    let mut forged = tpl.clone();
    let mut nonce = 0u64;
    loop {
        let (dg, _) = evaluate_pow(PowAlgorithm::Hybrid, &commit, nonce, &dag, &chain.params.pow_config);
        if !hash_meets_target(&dg, forged.header.bits) {
            break;
        }
        nonce += 1;
    }
    forged.header.nonce = nonce;
    let tnow = forged.header.timestamp;
    let (d, r) = timed(500, || chain.submit_block_with_time(forged.clone(), tnow).is_err());
    res.insert("forged_pow_full_path".into(), json!({"dist_us": d, "rejected": r}));

    // reference: single PoW evaluation cost and mining-valid block verify
    let (d, _) = timed(500, || {
        let _ = evaluate_pow(PowAlgorithm::Hybrid, &commit, 12345, &dag, &chain.params.pow_config);
        false
    });
    res.insert("reference_single_pow_eval".into(), json!({"dist_us": d}));
    res.insert("dag_builds_during_all_classes".into(), json!(chain.dag_builds() - builds0));
    res.insert("dag_cache_len".into(), json!(chain.dag_cache_len()));
    serde_json::Value::Object(res)
}

async fn honest_latency(chain: Arc<Mutex<Blockchain>>, dur: Duration) -> Dist {
    let mut v = Vec::new();
    let end = Instant::now() + dur;
    while Instant::now() < end {
        let c = chain.clone();
        let t = Instant::now();
        tokio::task::spawn_blocking(move || {
            let g = c.lock().unwrap();
            g.tip_meta().unwrap().height
        })
        .await
        .unwrap();
        v.push(t.elapsed().as_secs_f64() * 1e6);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    dist(v)
}

async fn start_node() -> (Arc<P2pState>, Arc<Mutex<Blockchain>>, String, Vec<Block>) {
    let (chain, blocks) = build_chain();
    let chain = Arc::new(Mutex::new(chain));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("127.0.0.1:{}", l.local_addr().unwrap().port());
    drop(l);
    let node = P2pState::new("storm-target".into(), addr.clone(), chain.clone());
    node.clone().start_listener().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    (node, chain, addr, blocks)
}

fn hs(i: u64) -> NetMessage {
    NetMessage::Handshake {
        protocol_version: PROTOCOL_VERSION,
        chain_id: Network::Testnet.chain_id(),
        node_id: format!("attacker-{i}"),
        listen_addr: format!("127.0.0.1:{}", 40000 + i),
        tip_height: 0,
        tip_hash: Hash256::ZERO,
        cum_work: "1".into(),
    }
}

#[derive(Clone, Copy)]
enum Kind {
    BadBlocks,
    Orphans,
}

async fn scenario(name: &str, kind: Kind, conns: usize, reconnect: bool, secs: u64) -> serde_json::Value {
    let (node, chain, addr, blocks) = start_node().await;
    let cid = Network::Testnet.chain_id();
    let idle = honest_latency(chain.clone(), Duration::from_millis(1000)).await;
    let sent = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let conns_made = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let template = blocks[2].clone();
    let mut tasks = vec![];
    for c in 0..conns {
        let (addr, sent, stop, conns_made, template) = (addr.clone(), sent.clone(), stop.clone(), conns_made.clone(), template.clone());
        tasks.push(tokio::spawn(async move {
            let mut k = 0u64;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok(mut s) = TcpStream::connect(&addr).await else { break };
                conns_made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if write_frame(&mut s, cid, &hs(c as u64)).await.is_err() {
                    break;
                }
                loop {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    k += 1;
                    let mut b = template.clone();
                    match kind {
                        Kind::BadBlocks => {
                            // valid shape, claims real parent + next height, garbage nonce => full-path forged PoW
                            b.header.prev_hash = template.hash();
                            b.header.height = 4;
                            b.header.nonce = k;
                        }
                        Kind::Orphans => {
                            b.header.prev_hash = hash_domain("storm/tcp-orphan", &(c as u64 * 1_000_000_000 + k).to_le_bytes());
                            b.header.height = 4;
                        }
                    }
                    if write_frame(&mut s, cid, &NetMessage::NewBlock(b)).await.is_err() {
                        break; // dropped/banned
                    }
                    sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if k % 8 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                if !reconnect {
                    break;
                }
            }
        }));
    }
    // sampler
    let cpu0 = cpu_ticks();
    let t0 = Instant::now();
    let mut backlog_samples = Vec::new();
    let stats_node = node.clone();
    let lat_chain = chain.clone();
    let lat = tokio::spawn(async move { honest_latency(lat_chain, Duration::from_secs(secs)).await });
    while t0.elapsed() < Duration::from_secs(secs) {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let st = stats_node.stats().await;
        let backlog = sent.load(std::sync::atomic::Ordering::Relaxed) as i64 - st.blocks_received as i64;
        backlog_samples.push(backlog.max(0) as f64);
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let wall = t0.elapsed().as_secs_f64();
    let cpu = (cpu_ticks() - cpu0) as f64 / 100.0;
    let during = lat.await.unwrap();
    for t in tasks {
        let _ = tokio::time::timeout(Duration::from_secs(1), t).await;
    }
    let st = node.stats().await;
    let (ob, obytes, oev, oref) = chain.lock().unwrap().orphan_stats();
    let dag_builds = chain.lock().unwrap().dag_builds();
    json!({
        "scenario": name, "attacker_connections": conns, "reconnect_after_drop": reconnect, "seconds": secs,
        "frames_sent_by_attackers": sent.load(std::sync::atomic::Ordering::Relaxed),
        "tcp_connections_opened": conns_made.load(std::sync::atomic::Ordering::Relaxed),
        "blocks_processed_by_node": st.blocks_received,
        "process_cpu_seconds": cpu, "wall_seconds": wall,
        "cpu_saturation_pct_of_one_core": 100.0 * cpu / wall,
        "attacker_backlog_frames": dist(backlog_samples),
        "honest_tip_query_latency_us_idle": idle, "honest_tip_query_latency_us_during": during,
        "bans_total": st.bans_total, "throttle_events": st.throttle_events,
        "invalid_messages_rejected": st.invalid_messages_rejected,
        "orphan_syncs_suppressed": st.orphan_syncs_suppressed,
        "orphan_pool": {"blocks": ob, "bytes": obytes, "evicted": oev, "refused": oref},
        "dag_builds_total": dag_builds, "node_connected_peers_end": st.connected_peers,
    })
}

pub fn run(out: &str, secs: u64) {
    let costs = class_costs();
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    let scen = rt.block_on(async {
        vec![
            scenario("S1_single_conn_forged_pow_blocks", Kind::BadBlocks, 1, false, secs).await,
            scenario("S2_reconnect_storm_forged_pow_blocks_8conns", Kind::BadBlocks, 8, true, secs).await,
            scenario("S3_orphan_flood_single_conn", Kind::Orphans, 1, false, secs).await,
            scenario("S4_orphan_flood_reconnect_8conns", Kind::Orphans, 8, true, secs).await,
        ]
    });
    write_json(out, &json!({
        "binary_sha256": binary_sha256(), "host_cpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "params": {"chain": "fast_test", "pow": "mrd-hybrid testnet_default (scratch 256 lanes, 24 mem rounds, 12 compute rounds), DAG 512 KiB",
                   "token_bucket": {"capacity": meridian_net::BUCKET_CAPACITY, "refill_per_s": meridian_net::BUCKET_REFILL_PER_SEC},
                   "orphan_limits": {"blocks": 64, "bytes": 8000000, "per_peer": 16, "height_ahead": 288}},
        "per_class_rejection_cost": costs, "tcp_scenarios": scen,
        "caveat": "Loopback only: all attackers share 127.0.0.1 but get distinct ip:port identities by design (testnet), so reconnecting attackers evade bans here; on non-loopback networks identity is the source IP."
    }));
}
