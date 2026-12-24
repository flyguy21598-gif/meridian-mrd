//! Static source-code guardrail audit across consensus-critical crates.
use crate::common::*;
use serde_json::json;
use std::path::Path;

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                collect_rs_files(&p, out);
            } else if p.extension().and_then(|x| x.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }
}

pub fn run(out: &str, repo_root: &str) {
    let root = Path::new(repo_root);
    let consensus_crates = ["meridian-crypto", "meridian-pow", "meridian-monetary", "meridian-core"];
    let mut unsafe_hits = Vec::new();
    let mut static_mut_hits = Vec::new();
    let mut env_var_hits = Vec::new();
    let mut files_scanned = 0usize;

    for c in consensus_crates {
        let mut files = Vec::new();
        collect_rs_files(&root.join("crates").join(c).join("src"), &mut files);
        files.sort();
        for f in files {
            files_scanned += 1;
            let text = std::fs::read_to_string(&f).unwrap();
            let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy().to_string();
            for (idx, line) in text.lines().enumerate() {
                let t = line.trim();
                if t.starts_with("//") {
                    continue;
                }
                if t.contains("unsafe ") || t.contains("unsafe{") {
                    unsafe_hits.push(format!("{rel}:{}", idx + 1));
                }
                if t.contains("static mut ") {
                    static_mut_hits.push(format!("{rel}:{}", idx + 1));
                }
                if t.contains("std::env::var") || t.contains("env::var(") {
                    env_var_hits.push(format!("{rel}:{}", idx + 1));
                }
            }
        }
    }

    // Verify exact mainnet lock literal
    let consensus_src = std::fs::read_to_string(root.join("crates/meridian-core/src/consensus.rs")).unwrap();
    let mainnet_lock_literal = consensus_src.contains("pub const PUBLIC_MAINNET_LAUNCH_BLOCKED: bool = true;");
    let mainnet_lock_runtime = meridian_core::PUBLIC_MAINNET_LAUNCH_BLOCKED;

    // Verify single definitions & pinned values of monetary tail constants
    let monetary_src = std::fs::read_to_string(root.join("crates/meridian-monetary/src/lib.rs")).unwrap();
    let min_defs = monetary_src.matches("MIN_TAIL_SUBSIDY_ARCS:").count();
    let max_defs = monetary_src.matches("MAX_TAIL_SUBSIDY_ARCS:").count();
    let tgt_defs = monetary_src.matches("TARGET_FEE_SECURITY_ARCS:").count();
    let tail_pinned = meridian_monetary::MIN_TAIL_SUBSIDY_ARCS == 50_000_000
        && meridian_monetary::MAX_TAIL_SUBSIDY_ARCS == 200_000_000
        && meridian_monetary::TARGET_FEE_SECURITY_ARCS == 150_000_000
        && min_defs == 1
        && max_defs == 1
        && tgt_defs == 1;

    // Verify no node/cli code mentions mutating tail bounds or overriding mainnet lock
    let mut mutation_hits = Vec::new();
    for c in ["meridian-node", "meridian-cli", "meridian-net"] {
        let mut files = Vec::new();
        collect_rs_files(&root.join("crates").join(c).join("src"), &mut files);
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy().to_string();
            for (idx, line) in text.lines().enumerate() {
                if line.contains("PUBLIC_MAINNET_LAUNCH_BLOCKED = false")
                    || line.contains("MIN_TAIL_SUBSIDY_ARCS =")
                    || line.contains("MAX_TAIL_SUBSIDY_ARCS =")
                {
                    mutation_hits.push(format!("{rel}:{}", idx + 1));
                }
            }
        }
    }

    let all_pass = unsafe_hits.is_empty()
        && static_mut_hits.is_empty()
        && env_var_hits.is_empty()
        && mainnet_lock_literal
        && mainnet_lock_runtime
        && tail_pinned
        && mutation_hits.is_empty();

    write_json(out, &json!({
        "binary_sha256": binary_sha256(),
        "consensus_crates_scanned": consensus_crates,
        "files_scanned": files_scanned,
        "unsafe_hits": unsafe_hits,
        "static_mut_hits": static_mut_hits,
        "env_var_hits": env_var_hits,
        "mainnet_lock_literal_present": mainnet_lock_literal,
        "mainnet_lock_runtime_true": mainnet_lock_runtime,
        "tail_constants_single_def_and_pinned": tail_pinned,
        "tail_values_arcs": {
            "min": meridian_monetary::MIN_TAIL_SUBSIDY_ARCS,
            "max": meridian_monetary::MAX_TAIL_SUBSIDY_ARCS,
            "target_fee": meridian_monetary::TARGET_FEE_SECURITY_ARCS,
        },
        "cli_rpc_mutation_hits": mutation_hits,
        "all_guardrails_passed": all_pass,
    }));
    assert!(all_pass, "guardrails check failed");
}
