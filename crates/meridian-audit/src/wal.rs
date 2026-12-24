//! SQLite WAL checkpoint profiling and multi-seed SIGKILL crash/backup fault harness.
use crate::common::*;
use meridian_core::{CheckpointPolicy, OutPoint, Storage, TxOutput, UtxoEntry};
use meridian_crypto::{hash_domain, Keypair, Network};
use rand::Rng;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use rusqlite::Connection;
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MINT_PER_SEQ: u64 = 1_000_000;

fn bench_one_policy(name: &str, policy: CheckpointPolicy, commits: usize, churn: usize) -> serde_json::Value {
    let dir = std::env::temp_dir().join(format!("mrd_wal_bench_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("bench.sqlite");

    let storage = Storage::open_with_policy(&db_path, policy).unwrap();
    let addr = Keypair::generate().address(Network::Testnet);

    // Seed initial UTXO pool
    let mut live: Vec<OutPoint> = Vec::with_capacity(churn * 2);
    storage
        .with_transaction(|| -> Result<(), meridian_core::StorageError> {
            for i in 0..churn {
                let op = OutPoint {
                    txid: hash_domain("wal/init", &(i as u64).to_le_bytes()),
                    vout: 0,
                };
                storage.put_utxo(&UtxoEntry {
                    outpoint: op.clone(),
                    output: TxOutput { amount: 1000, recipient: addr.clone() },
                    height: 0,
                    is_coinbase: false,
                })?;
                live.push(op);
            }
            Ok(())
        })
        .unwrap();

    // Concurrent reader thread to exercise WAL reader/checkpoint contention
    let stop_reader = Arc::new(AtomicBool::new(false));
    let sr = stop_reader.clone();
    let rpath = db_path.clone();
    let reader = std::thread::spawn(move || {
        let Ok(c) = Connection::open(&rpath) else { return 0u64 };
        let _ = c.busy_timeout(Duration::from_millis(5000));
        let mut reads = 0u64;
        while !sr.load(Ordering::Relaxed) {
            let _: Result<i64, _> = c.query_row("SELECT COUNT(*) FROM utxos", [], |r| r.get(0));
            reads += 1;
            std::thread::sleep(Duration::from_micros(500));
        }
        reads
    });

    storage.enable_timing(true);
    let t_start = Instant::now();
    let mut next_id = churn as u64;
    let mut max_wal_bytes = 0u64;
    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));

    for c in 0..commits {
        storage
            .with_transaction(|| -> Result<(), meridian_core::StorageError> {
                // Delete `churn` oldest UTXOs and insert `churn + 1` new ones
                for i in 0..churn {
                    storage.delete_utxo(&live[i])?;
                }
                live.drain(0..churn);
                for j in 0..=churn {
                    next_id += 1;
                    let op = OutPoint {
                        txid: hash_domain("wal/churn", &next_id.to_le_bytes()),
                        vout: j as u32,
                    };
                    storage.put_utxo(&UtxoEntry {
                        outpoint: op.clone(),
                        output: TxOutput { amount: 1000, recipient: addr.clone() },
                        height: (c + 1) as u64,
                        is_coinbase: false,
                    })?;
                    live.push(op);
                }
                storage.set_meta("seq", &(c + 1).to_string())?;
                Ok(())
            })
            .unwrap();
        if c % 50 == 0 {
            if let Ok(m) = std::fs::metadata(&wal_path) {
                max_wal_bytes = max_wal_bytes.max(m.len());
            }
        }
    }
    let total_wall_s = t_start.elapsed().as_secs_f64();
    let timings = storage.take_timings();
    stop_reader.store(true, Ordering::Relaxed);
    let reader_queries = reader.join().unwrap_or(0);

    // Measure online VACUUM INTO backup latency
    let bak_path = dir.join("online_backup.sqlite");
    let tb = Instant::now();
    storage.backup_to(&bak_path).unwrap();
    let backup_ms = tb.elapsed().as_secs_f64() * 1e3;
    let backup_bytes = std::fs::metadata(&bak_path).map(|m| m.len()).unwrap_or(0);
    let final_wal_bytes = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    let db_bytes = std::fs::metadata(&db_path).map(|m| m.len()).unwrap_or(0);
    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);

    let total_ms: Vec<f64> = timings
        .iter()
        .map(|t| (t.begin_wait_ns + t.body_ns + t.commit_ns + t.checkpoint_ns) as f64 / 1e6)
        .collect();
    let commit_only_ms: Vec<f64> = timings.iter().map(|t| t.commit_ns as f64 / 1e6).collect();
    let ckpt_ms: Vec<f64> = timings.iter().map(|t| t.checkpoint_ns as f64 / 1e6).collect();
    let begin_wait_us: Vec<f64> = timings.iter().map(|t| t.begin_wait_ns as f64 / 1e3).collect();

    json!({
        "policy": name,
        "commits": commits,
        "churn_per_commit": format!("{} del + {} ins", churn, churn + 1),
        "total_wall_s": total_wall_s,
        "commits_per_sec": commits as f64 / total_wall_s,
        "reader_queries_during_bench": reader_queries,
        "tx_total_ms": dist(total_ms),
        "commit_only_ms": dist(commit_only_ms),
        "inline_checkpoint_ms": dist(ckpt_ms),
        "begin_lock_wait_us": dist(begin_wait_us),
        "max_wal_bytes": max_wal_bytes,
        "final_wal_bytes": final_wal_bytes,
        "db_bytes": db_bytes,
        "online_vacuum_backup_ms": backup_ms,
        "online_vacuum_backup_bytes": backup_bytes,
    })
}

pub fn run_bench(out: &str, commits: usize, churn: usize) {
    let results = vec![
        bench_one_policy("InlineTruncate", CheckpointPolicy::InlineTruncate, commits, churn),
        bench_one_policy("InlinePassive", CheckpointPolicy::InlinePassive, commits, churn),
        bench_one_policy("Background_250ms", CheckpointPolicy::Background { interval_ms: 250 }, commits, churn),
        bench_one_policy("None_Autocheckpoint", CheckpointPolicy::None, commits, churn),
    ];
    write_json(out, &json!({
        "binary_sha256": binary_sha256(),
        "commits": commits,
        "churn_per_commit": churn,
        "policies": results,
    }));
}

/// Child process for SIGKILL fault-injection. Commits UTXO churn in a loop, prints `ACK <seq>`
/// after each commit, and takes an online `VACUUM INTO` snapshot every 25 commits.
pub fn run_child(db_path: &str, policy_name: &str, seed: u64) {
    let policy = match policy_name {
        "InlineTruncate" => CheckpointPolicy::InlineTruncate,
        "InlinePassive" => CheckpointPolicy::InlinePassive,
        "Background" => CheckpointPolicy::Background { interval_ms: 150 },
        _ => CheckpointPolicy::None,
    };
    let path = PathBuf::from(db_path);
    let storage = Storage::open_with_policy(&path, policy).unwrap();
    let bak_dir = path.parent().unwrap().join("backups");
    let _ = std::fs::create_dir_all(&bak_dir);
    let addr = Keypair::from_secret_bytes(&[seed as u8; 32]).address(Network::Testnet);

    let mut seq: u64 = storage
        .get_meta("seq")
        .unwrap()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut prev_op: Option<OutPoint> = None;
    if seq > 0 {
        prev_op = Some(OutPoint {
            txid: hash_domain("wal/fault", &seq.to_le_bytes()),
            vout: 0,
        });
    }

    loop {
        seq += 1;
        let new_op = OutPoint {
            txid: hash_domain("wal/fault", &seq.to_le_bytes()),
            vout: 0,
        };
        let old = prev_op.clone();
        storage
            .with_transaction(|| -> Result<(), meridian_core::StorageError> {
                if let Some(op) = &old {
                    storage.delete_utxo(op)?;
                }
                // Maintain exact conservation: total supply == seq * MINT_PER_SEQ
                // Spread across 10 outputs to create multi-page WAL churn.
                let per = (seq * MINT_PER_SEQ) / 10;
                let rem = (seq * MINT_PER_SEQ) % 10;
                // Delete previous auxiliary outputs if any
                if seq > 1 {
                    let prev_txid = hash_domain("wal/fault", &(seq - 1).to_le_bytes());
                    for v in 1..10u32 {
                        storage.delete_utxo(&OutPoint { txid: prev_txid, vout: v })?;
                    }
                }
                for v in 0..10u32 {
                    let amt = if v == 0 { per + rem } else { per };
                    storage.put_utxo(&UtxoEntry {
                        outpoint: OutPoint { txid: new_op.txid, vout: v },
                        output: TxOutput { amount: amt, recipient: addr.clone() },
                        height: seq,
                        is_coinbase: true,
                    })?;
                }
                storage.set_meta("seq", &seq.to_string())?;
                Ok(())
            })
            .unwrap();
        prev_op = Some(new_op);
        println!("ACK {seq}");
        if seq % 5 == 0 {
            let _ = storage.backup_to(&bak_dir.join(format!("snap_{seq:06}.sqlite")));
        }
    }
}

fn check_sqlite_db(path: &Path) -> (bool, u64, u64, bool) {
    let Ok(conn) = Connection::open(path) else {
        return (false, 0, 0, false);
    };
    let integrity: String = conn
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .unwrap_or_else(|_| "error".into());
    if integrity != "ok" {
        return (false, 0, 0, false);
    }
    let seq: u64 = conn
        .query_row("SELECT value FROM meta WHERE key = 'seq'", [], |r| r.get::<_, String>(0))
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let sum: u64 = conn
        .query_row("SELECT COALESCE(SUM(amount), 0) FROM utxos", [], |r| r.get::<_, i64>(0))
        .unwrap_or(-1) as u64;
    let conserved = sum == seq * MINT_PER_SEQ;
    (true, seq, sum, conserved)
}

pub fn run_fault(out: &str, seeds: usize) {
    let exe = std::env::current_exe().unwrap();
    let mut trials = Vec::new();
    for policy in ["InlineTruncate", "Background"] {
        for seed in 1..=(seeds as u64) {
            let mut rng = ChaCha20Rng::seed_from_u64(0xFA01_7000 + seed * 97 + if policy == "Background" { 1 } else { 0 });
            let delay_ms: u64 = rng.gen_range(120..450);
            let dir = std::env::temp_dir().join(format!("mrd_wal_fault_{policy}_s{seed}_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let db_path = dir.join("meridian.sqlite");

            let mut child = Command::new(&exe)
                .args(["wal-child", "--db", db_path.to_str().unwrap(), "--policy", policy, "--seed", &seed.to_string()])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();

            let stdout = child.stdout.take().unwrap();
            let last_ack = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let la = last_ack.clone();
            let reader = std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines().flatten() {
                    if let Some(rest) = line.strip_prefix("ACK ") {
                        if let Ok(n) = rest.trim().parse::<u64>() {
                            la.store(n, Ordering::SeqCst);
                        }
                    }
                }
            });

            std::thread::sleep(Duration::from_millis(delay_ms));
            // Hard SIGKILL
            let _ = Command::new("kill").args(["-9", &child.id().to_string()]).status();
            let _ = child.wait();
            let _ = reader.join();
            let acked = last_ack.load(Ordering::SeqCst);

            // 1. Raw single-file copy FIRST (omitting -wal/-shm) BEFORE opening db_path,
            //    otherwise opening db_path triggers SQLite WAL recovery and checkpoints the file!
            let raw_copy = dir.join("raw_single_file_copy.sqlite");
            let _ = std::fs::copy(&db_path, &raw_copy);
            let (raw_ok, raw_seq, _raw_sum, raw_conserved) = check_sqlite_db(&raw_copy);

            // 2. Full DB + WAL recovery on original directory
            let (wal_ok, wal_seq, _wal_sum, wal_conserved) = check_sqlite_db(&db_path);
            let wal_no_loss = wal_seq >= acked;

            // 3. Online VACUUM INTO snapshots
            let mut snap_total = 0usize;
            let mut snap_ok = 0usize;
            let bak_dir = dir.join("backups");
            if let Ok(rd) = std::fs::read_dir(&bak_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("sqlite") {
                        snap_total += 1;
                        let (ok, _, _, cons) = check_sqlite_db(&p);
                        if ok && cons {
                            snap_ok += 1;
                        }
                    }
                }
            }

            let _ = std::fs::remove_dir_all(&dir);
            trials.push(json!({
                "policy": policy,
                "seed": seed,
                "kill_delay_ms": delay_ms,
                "last_acked_seq": acked,
                "wal_recovery": {"integrity_ok": wal_ok, "recovered_seq": wal_seq, "conserved": wal_conserved, "no_acked_loss": wal_no_loss},
                "raw_single_file_copy": {"integrity_ok": raw_ok, "seq": raw_seq, "conserved": raw_conserved, "lag_behind_ack": acked.saturating_sub(raw_seq)},
                "vacuum_into_snapshots": {"total": snap_total, "valid_and_conserved": snap_ok},
            }));
        }
    }

    let mut summary = serde_json::Map::new();
    for policy in ["InlineTruncate", "Background"] {
        let sub: Vec<&serde_json::Value> = trials.iter().filter(|t| t["policy"] == policy).collect();
        let n = sub.len();
        let wal_pass = sub.iter().filter(|t| t["wal_recovery"]["integrity_ok"].as_bool().unwrap() && t["wal_recovery"]["conserved"].as_bool().unwrap() && t["wal_recovery"]["no_acked_loss"].as_bool().unwrap()).count();
        let raw_pass = sub.iter().filter(|t| t["raw_single_file_copy"]["integrity_ok"].as_bool().unwrap() && t["raw_single_file_copy"]["conserved"].as_bool().unwrap()).count();
        let raw_max_lag = sub.iter().map(|t| t["raw_single_file_copy"]["lag_behind_ack"].as_u64().unwrap()).max().unwrap_or(0);
        let snaps_total: u64 = sub.iter().map(|t| t["vacuum_into_snapshots"]["total"].as_u64().unwrap()).sum();
        let snaps_valid: u64 = sub.iter().map(|t| t["vacuum_into_snapshots"]["valid_and_conserved"].as_u64().unwrap()).sum();
        summary.insert(policy.into(), json!({
            "trials": n,
            "wal_recovery_pass": wal_pass,
            "raw_copy_valid_and_conserved": raw_pass,
            "raw_copy_max_lag_commits": raw_max_lag,
            "vacuum_snapshots_total": snaps_total,
            "vacuum_snapshots_valid": snaps_valid,
        }));
    }

    write_json(out, &json!({
        "binary_sha256": binary_sha256(),
        "seeds_per_policy": seeds,
        "summary": summary,
        "trials": trials,
    }));
}
