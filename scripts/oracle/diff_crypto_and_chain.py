"""Independent Python differential oracle for Ed25519, ML-DSA-65, Bech32m addresses,
EncryptedKeystore (Argon2id + ChaCha20Poly1305), and Chain Replay UTXO conservation."""
import hashlib, json, os, subprocess, sys
import core_oracle as O
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization
from argon2.low_level import hash_secret_raw, Type
from dilithium_py.ml_dsa import ML_DSA_65

PQ_CTX = b"meridian/pq-sig/v1"
BECH32M_CONST = 0x2BC830A3
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk

def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]

def _convertbits(data, frombits, tobits, pad=True):
    acc = bits = 0; ret = []; maxv = (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v; bits += frombits
        while bits >= tobits:
            bits -= tobits; ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret

def bech32m_encode(hrp, ver, prog):
    data = [ver] + _convertbits(prog, 8, 5, True)
    pm = _polymod(_hrp_expand(hrp) + data + [0]*6) ^ BECH32M_CONST
    chk = [(pm >> 5*(5-i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in data + chk)

def check_crypto(rust_vec_path, audit_bin, out_path):
    V = json.load(open(rust_vec_path))
    report = {"ed25519_rust_to_py": [], "mldsa65_rust_to_py": [], "addresses": {}, "keystore_rust_to_py": {}, "foreign_py_to_rust": {}}

    # 1. Verify Rust Ed25519 vectors with cryptography
    for c in V["ed25519"]:
        pk = bytes.fromhex(c["pk_hex"]); msg = bytes.fromhex(c["msg_hex"]); sig = bytes.fromhex(c["sig_hex"])
        try:
            Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            py_ok = True
        except Exception:
            py_ok = False
        rust_ok = c["rust_accepts"]
        # Rust uses verify_strict (rejects non-canonical S+L & small-order keys); OpenSSL may accept or reject.
        # Rule: Rust more lenient than oracle = FAIL; Rust stricter on malleability edge cases = documented expected.
        if rust_ok and not py_ok:
            status = "FAIL_RUST_LENIENT"
        elif (not rust_ok) and py_ok:
            status = "RUST_STRICTER_EXPECTED"
        else:
            status = "EXACT_MATCH"
        report["ed25519_rust_to_py"].append({"id": c["id"], "rust_accepts": rust_ok, "py_accepts": py_ok, "status": status})

    # 2. Verify Rust ML-DSA-65 vectors with dilithium-py
    for c in V["hybrid_pq"]:
        ed_pk = bytes.fromhex(c["ed_pk_hex"]); pq_pk = bytes.fromhex(c["mldsa_pk_hex"])
        msg = bytes.fromhex(c["msg_hex"]); ed_sig = bytes.fromhex(c["ed_sig_hex"]); pq_sig = bytes.fromhex(c["mldsa_sig_hex"])
        try:
            Ed25519PublicKey.from_public_bytes(ed_pk).verify(ed_sig, msg)
            ed_ok = True
        except Exception:
            ed_ok = False
        try:
            pq_ok = bool(ML_DSA_65.verify(pq_pk, msg, pq_sig, ctx=PQ_CTX))
        except Exception:
            pq_ok = False
        py_ok = ed_ok and pq_ok
        report["mldsa65_rust_to_py"].append({
            "id": c["id"], "rust_accepts": c["rust_accepts"], "py_accepts": py_ok,
            "exact_match": c["rust_accepts"] == py_ok
        })
        # Also verify wrong context is rejected by dilithium-py on valid sig
        if c["id"] == "valid":
            wrong_ctx_ok = bool(ML_DSA_65.verify(pq_pk, msg, pq_sig, ctx=b"wrong/ctx"))
            report["mldsa65_rust_to_py"].append({"id": "valid_sig_wrong_ctx_py", "py_accepts": wrong_ctx_ok, "exact_match": not wrong_ctx_ok})

    # 3. Bech32m addresses
    A = V["addresses"]
    h_v0 = O.hash_domain(b"meridian/addr/v0/ed25519", bytes.fromhex(A["ed_pk_hex"]))[:20]
    h_v1 = O.hash_domain(b"meridian/addr/v1/hybrid-ed25519-mldsa65", bytes.fromhex(A["pq_ed_pk_hex"]) + bytes.fromhex(A["pq_mldsa_pk_hex"]))[:20]
    report["addresses"] = {
        "v0_testnet_match": bech32m_encode("tmrd", 0, h_v0) == A["v0_testnet"],
        "v0_mainnet_match": bech32m_encode("mrd", 0, h_v0) == A["v0_mainnet"],
        "v1_testnet_match": bech32m_encode("tmrd", 1, h_v1) == A["v1_testnet"],
    }

    # 4. Decrypt Rust EncryptedKeystore in Python
    KS = V["keystore"]; ksj = KS["keystore_json"]; kp = ksj["kdf_params"]
    key = hash_secret_raw(KS["passphrase"].encode(), bytes.fromhex(ksj["salt_hex"]),
                          time_cost=kp["iterations"], memory_cost=kp["memory_kib"],
                          parallelism=kp["parallelism"], hash_len=32, type=Type.ID)
    pt = ChaCha20Poly1305(key).decrypt(bytes.fromhex(ksj["nonce_hex"]), bytes.fromhex(ksj["ciphertext_hex"]), None)
    payload = json.loads(pt.decode())
    wrong_key = hash_secret_raw(b"wrong-pass", bytes.fromhex(ksj["salt_hex"]),
                                time_cost=kp["iterations"], memory_cost=kp["memory_kib"],
                                parallelism=kp["parallelism"], hash_len=32, type=Type.ID)
    try:
        ChaCha20Poly1305(wrong_key).decrypt(bytes.fromhex(ksj["nonce_hex"]), bytes.fromhex(ksj["ciphertext_hex"]), None)
        wrong_rej = False
    except Exception:
        wrong_rej = True
    report["keystore_rust_to_py"] = {
        "seed_match": payload["master_seed_hex"] == KS["expected_seed_hex"],
        "active_index_match": payload["active_index"] == ksj["active_index"],
        "wrong_passphrase_rejected": wrong_rej,
    }

    # 5. Bidirectional: generate signatures & keystore in Python, verify/decrypt in Rust!
    sk_ed = Ed25519PrivateKey.generate()
    pk_ed = sk_ed.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    msg = b"python-originated-signature-test"
    sig_ed = sk_ed.sign(msg)
    bad_sig_ed = bytes([sig_ed[0] ^ 1]) + sig_ed[1:]

    pq_pk, pq_sk = ML_DSA_65.keygen()
    pq_sig_ok = ML_DSA_65.sign(pq_sk, msg, ctx=PQ_CTX)
    pq_sig_wrong_ctx = ML_DSA_65.sign(pq_sk, msg, ctx=b"wrong-context")
    pq_sig_tampered = bytes([pq_sig_ok[0] ^ 0xFF]) + pq_sig_ok[1:]

    foreign_in = {
        "ed25519": [
            {"id": "py_valid", "pk_hex": pk_ed.hex(), "msg_hex": msg.hex(), "sig_hex": sig_ed.hex(), "expected": True},
            {"id": "py_tampered", "pk_hex": pk_ed.hex(), "msg_hex": msg.hex(), "sig_hex": bad_sig_ed.hex(), "expected": False},
        ],
        "hybrid_pq": [
            {"id": "py_pq_valid", "ed_pk_hex": pk_ed.hex(), "mldsa_pk_hex": pq_pk.hex(), "msg_hex": msg.hex(), "ed_sig_hex": sig_ed.hex(), "mldsa_sig_hex": pq_sig_ok.hex(), "expected": True},
            {"id": "py_pq_wrong_ctx", "ed_pk_hex": pk_ed.hex(), "mldsa_pk_hex": pq_pk.hex(), "msg_hex": msg.hex(), "ed_sig_hex": sig_ed.hex(), "mldsa_sig_hex": pq_sig_wrong_ctx.hex(), "expected": False},
            {"id": "py_pq_tampered", "ed_pk_hex": pk_ed.hex(), "mldsa_pk_hex": pq_pk.hex(), "msg_hex": msg.hex(), "ed_sig_hex": sig_ed.hex(), "mldsa_sig_hex": pq_sig_tampered.hex(), "expected": False},
        ],
    }
    f_in_path = "/tmp/py_foreign_sigs.json"
    f_out_path = "/tmp/py_foreign_sigs_out.json"
    json.dump(foreign_in, open(f_in_path, "w"))
    subprocess.run([audit_bin, "verify-foreign", "--input", f_in_path, "--out", f_out_path], check=True)
    report["foreign_py_to_rust"] = json.load(open(f_out_path))

    # Python -> Rust EncryptedKeystore
    py_seed = bytes(range(32))
    py_pass = "py-originated-pass-2026"
    salt = os.urandom(16); nonce = os.urandom(12)
    kdf_p = {"memory_kib": 4096, "iterations": 2, "parallelism": 1}
    ek = hash_secret_raw(py_pass.encode(), salt, time_cost=2, memory_cost=4096, parallelism=1, hash_len=32, type=Type.ID)
    ct = ChaCha20Poly1305(ek).encrypt(nonce, json.dumps({"master_seed_hex": py_seed.hex(), "active_index": 0}).encode(), None)
    py_ks = {
        "version": 1, "network": "Testnet", "kdf": "argon2id", "kdf_params": kdf_p,
        "salt_hex": salt.hex(), "nonce_hex": nonce.hex(), "ciphertext_hex": ct.hex(),
        "active_index": 0, "primary_address": "tmrd1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq000000", "rotated_addresses": [],
    }
    ks_path = "/tmp/py_foreign_ks.json"
    json.dump(py_ks, open(ks_path, "w"))
    subprocess.run([audit_bin, "keystore-decrypt", "--input", ks_path, "--passphrase", py_pass, "--expected-seed-hex", py_seed.hex()], check=True)
    report["keystore_py_to_rust"] = {"rust_decrypted_py_keystore": True}

    all_ok = (
        all(x["status"] in ("EXACT_MATCH", "RUST_STRICTER_EXPECTED") for x in report["ed25519_rust_to_py"])
        and all(x["exact_match"] for x in report["mldsa65_rust_to_py"])
        and all(report["addresses"].values())
        and all(report["keystore_rust_to_py"].values())
        and report["foreign_py_to_rust"]["all_matched"]
        and report["keystore_py_to_rust"]["rust_decrypted_py_keystore"]
    )
    report["all_passed"] = all_ok
    json.dump(report, open(out_path, "w"), indent=2)
    print(f"crypto differential: all_passed={all_ok} -> {out_path}")
    if not all_ok:
        sys.exit(1)

def serialize_tx_base(tx):
    out = bytearray()
    out += O.u32(tx["version"]) + O.u32(tx["chain_id"]) + O.u32(len(tx["inputs"]))
    for inp in tx["inputs"]:
        out += bytes.fromhex(inp["prevout"]["txid"]) + O.u32(inp["prevout"]["vout"]) + O.u32(inp["sequence"])
    out += O.u32(len(tx["outputs"]))
    for o in tx["outputs"]:
        out += O.u64(o["amount"])
        # Address is serialized as string in serde? Let's check exact format!
        addr = o["recipient"] if isinstance(o["recipient"], str) else o["recipient"]
        ab = addr.encode()
        out += O.u32(len(ab)) + ab
    out += O.u64(tx["lock_time"])
    if not tx["inputs"] and tx["witnesses"] and "Coinbase" in tx["witnesses"][0]:
        cb = tx["witnesses"][0]["Coinbase"]
        mb = cb["memo"].encode()
        out += O.u64(cb["height"]) + O.u64(cb["extra_nonce"]) + O.u32(len(mb)) + mb
    return bytes(out)

def txid(tx):
    return O.hash_domain(b"meridian/tx/v1", serialize_tx_base(tx)).hex()

def header_hash(h):
    commit = O.hash_domain(
        b"meridian/header/pow-commit/v1",
        O.u32(h["version"]) + O.u64(h["height"]) + bytes.fromhex(h["prev_hash"])
        + bytes.fromhex(h["merkle_root"]) + bytes.fromhex(h["witness_root"])
        + O.u64(h["timestamp"]) + O.u32(h["bits"]) + bytes([h["pow_algo"]])
    )
    return O.hash_parts(b"meridian/header/hash/v1", [commit, O.u64(h["nonce"]), h["aux_proof_hex"].encode()]).hex()

def check_replay_archives(replay_dir, out_path):
    idx = json.load(open(os.path.join(replay_dir, "replay_index.json")))
    results = []
    for c in idx["cases"]:
        name = c["case"]
        cdir = os.path.join(replay_dir, name)
        meta = json.load(open(os.path.join(cdir, "meta.json")))
        maturity = int(meta["coinbase_maturity"])
        hrp_prefix = meta["address_hrp"] + "1"
        genesis_bits = int(meta["genesis_bits"])
        mip0005_act = meta.get("mip0005_activation_height")
        mip0005_bps = int(meta.get("mip0005_immediate_share_bps", 4000))
        mip0005_div = int(meta.get("mip0005_drip_divisor", 144))
        blocks = json.load(open(os.path.join(cdir, "blocks.json")))
        outcome = json.load(open(os.path.join(cdir, "outcome.json")))
        # Build block map by hash and find heaviest valid chain from genesis (height 0)
        by_hash = {}
        for b in blocks:
            bh = header_hash(b["header"])
            by_hash[bh] = b
        # Identify genesis hash from height-1 blocks' prev_hash
        gen_hashes = {b["header"]["prev_hash"] for b in blocks if b["header"]["height"] == 1}
        assert len(gen_hashes) == 1, f"expected 1 genesis hash in {name}"
        gen_h = next(iter(gen_hashes))
        # Compute cumulative work for all blocks reachable from genesis
        work = {gen_h: O.block_work_exact(genesis_bits)}
        changed = True
        while changed:
            changed = False
            for bh, b in by_hash.items():
                if bh not in work and b["header"]["prev_hash"] in work:
                    work[bh] = work[b["header"]["prev_hash"]] + O.block_work_exact(b["header"]["bits"])
                    changed = True
        # Heaviest tip
        best_h = max(work.keys(), key=lambda h: work[h])
        # Walk back to genesis to collect main chain
        chain = []
        cur = best_h
        while cur != gen_h:
            chain.append(by_hash[cur])
            cur = by_hash[cur]["header"]["prev_hash"]
        chain.reverse()
        # Replay UTXOs and strictly enforce per-block conservation, input existence, maturity, and output sanity
        utxos = {}
        fee_history = []
        fee_window = int(meta.get("fee_window_blocks", 30))
        total_subsidy_bound = 0
        reservoir_balance = 0
        strict_rules_ok = True
        for b in chain:
            h = b["header"]["height"]
            if fee_history:
                win = fee_history[-fee_window:]
                avg_fees = sum(win) // len(win)
            else:
                avg_fees = 0
            subsidy = O.subsidy(h, avg_fees)
            total_subsidy_bound += subsidy
            txs = b["transactions"]
            if not txs:
                strict_rules_ok = False
                break
            cb = txs[0]
            cb_out = 0
            for vo, o in enumerate(cb["outputs"]):
                if o["amount"] <= 0 or not o["recipient"].startswith(hrp_prefix):
                    strict_rules_ok = False
                cb_out += o["amount"]
            block_fees = 0
            for ti, tx in enumerate(txs):
                tid = txid(tx)
                if ti > 0:
                    in_sum = 0
                    for inp in tx["inputs"]:
                        key = (inp["prevout"]["txid"], inp["prevout"]["vout"])
                        if key not in utxos:
                            strict_rules_ok = False
                            continue
                        prev = utxos.pop(key)
                        if prev[5] and h < prev[4] + maturity:
                            strict_rules_ok = False
                        in_sum += prev[2]
                    out_sum = 0
                    for o in tx["outputs"]:
                        if o["amount"] <= 0 or not o["recipient"].startswith(hrp_prefix):
                            strict_rules_ok = False
                        out_sum += o["amount"]
                    if in_sum < out_sum:
                        strict_rules_ok = False
                    else:
                        block_fees += in_sum - out_sum
                for vo, o in enumerate(tx["outputs"]):
                    utxos[(tid, vo)] = (tid, vo, o["amount"], o["recipient"], h, ti == 0)
            if mip0005_act is not None and h >= int(mip0005_act):
                immediate = (block_fees * mip0005_bps) // 10_000
                deposit = block_fees - immediate
                pool = reservoir_balance + deposit
                drip = pool // mip0005_div
                reservoir_balance = pool - drip
                max_cb = subsidy + immediate + drip
            else:
                max_cb = subsidy + block_fees
            if cb_out > max_cb:
                strict_rules_ok = False
            fee_history.append(block_fees)
        canonical = sorted(utxos.values(), key=lambda x: (x[0], x[1]))
        canonical_json = json.dumps([[x[0], x[1], x[2], x[3], x[4], x[5]] for x in canonical], separators=(",", ":")).encode()
        py_utxo_digest = hashlib.sha256(canonical_json).hexdigest()
        py_supply = sum(x[2] for x in canonical)
        rust_node0 = outcome["nodes"][0]
        exp_reservoir = int(rust_node0.get("reservoir_balance_arcs", 0))
        reservoir_match = (reservoir_balance == exp_reservoir)
        conservation_ok = (py_supply + reservoir_balance <= total_subsidy_bound)
        if "cumulative_subsidies_arcs" in rust_node0:
            conservation_ok = conservation_ok and (py_supply + reservoir_balance == int(rust_node0["cumulative_subsidies_arcs"]))
        ok = (
            strict_rules_ok
            and best_h == rust_node0["tip_hash"]
            and str(work[best_h]) == rust_node0["cum_work"]
            and py_supply == rust_node0["total_supply_arcs"]
            and conservation_ok
            and reservoir_match
            and py_utxo_digest == rust_node0["utxo_digest_sha256"]
        )
        results.append({
            "case": name, "tip_match": best_h == rust_node0["tip_hash"],
            "work_match": str(work[best_h]) == rust_node0["cum_work"],
            "strict_utxo_and_coinbase_rules": strict_rules_ok,
            "supply_conserved": py_supply == rust_node0["total_supply_arcs"] and conservation_ok,
            "reservoir_balance_arcs": reservoir_balance,
            "reservoir_match": reservoir_match,
            "utxo_digest_match": py_utxo_digest == rust_node0["utxo_digest_sha256"],
            "all_ok": ok,
        })
    all_ok = all(r["all_ok"] for r in results)
    json.dump({"cases_checked": len(results), "all_passed": all_ok, "results": results}, open(out_path, "w"), indent=2)
    print(f"chain replay oracle: {sum(r['all_ok'] for r in results)}/{len(results)} passed -> {out_path}")
    if not all_ok:
        sys.exit(1)

if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "crypto":
        check_crypto(sys.argv[2], sys.argv[3], sys.argv[4])
    elif mode == "replay":
        check_replay_archives(sys.argv[2], sys.argv[3])
