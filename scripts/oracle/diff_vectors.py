"""Compare Rust-exported vectors with the independent oracle. Usage: diff_vectors.py rust_vectors.json out.json"""
import json, sys, time
import core_oracle as O
V = json.load(open(sys.argv[1])); res = {}
def rec(name, ok_list):
    bad = [x for x in ok_list if x is not True]
    res[name] = {"checked": len(ok_list), "mismatches": len(bad), "examples": bad[:6]}
res_h = []
for h in V["hash"]:
    d = h["domain"].encode(); data = bytes.fromhex(h["data"])
    ok = (O.hash_domain(d, data).hex() == h["hash"] and O.hash_parts(d, [data, b"zz"]).hex() == h["parts"] and O.xof(d, data, 100).hex() == h["xof100"])
    res_h.append(True if ok else {"domain": h["domain"]})
rec("hash_domain_parts_xof", res_h)
rec("merkle", [True if O.merkle_root([O.hash_domain(b"test/item", O.u64(i)) for i in range(m["n"])]).hex() == m["root"] else {"n": m["n"]} for m in V["merkle"]])
t_ok, w_ok, r_ok = [], [], []
for t in V["targets"]:
    tt = O.bits_to_target_int(t["bits"])
    t_ok.append(True if tt.to_bytes(32, "big").hex() == t["target"] else {"bits": hex(t["bits"])})
    r_ok.append(True if O.target_to_bits_int(tt) == t["roundtrip"] or tt == 0 else {"bits": hex(t["bits"]), "rust": t["roundtrip"], "oracle": O.target_to_bits_int(tt)})
    ow = O.block_work_exact(t["bits"])
    w_ok.append(True if str(ow) == t["work"] else {"bits": hex(t["bits"]), "rust": t["work"], "oracle": str(ow)})
rec("bits_to_target", t_ok); rec("target_to_bits_roundtrip", r_ok); rec("block_work_exact", w_ok)
rec("lwma_exact", [True if O.lwma_exact([tuple(x) for x in c["hist"]], c["spacing"], c["window"], c["max_bits"]) == c["next_bits"] else
                   {"id": c["id"], "rust": hex(c["next_bits"]), "oracle": hex(O.lwma_exact([tuple(x) for x in c["hist"]], c["spacing"], c["window"], c["max_bits"]))} for c in V["lwma"]])
rec("subsidy", [True if O.subsidy(s["height"], s["fees"]) == s["subsidy"] else {"h": s["height"], "f": s["fees"]} for s in V["subsidy"]])
P = V["pow"]; t0 = time.time()
dag = O.gen_dag(bytes.fromhex(P["seed"]), P["dag_kib"])
commit = bytes.fromhex(P["commit"])
rec("hybrid_pow_digests", [True if O.hybrid(commit, d["nonce"], dag, P["scratch_lanes"], P["memory_rounds"], P["compute_rounds"]).hex() == d["digest"] else {"nonce": d["nonce"]} for d in P["digests"]])
res["_total_mismatches"] = sum(v["mismatches"] for k, v in res.items() if isinstance(v, dict))
json.dump(res, open(sys.argv[2], "w"), indent=2)
for k, v in res.items():
    if isinstance(v, dict): print(f"{k:28s} checked={v['checked']:4d} mismatches={v['mismatches']}")
print("TOTAL MISMATCHES", res["_total_mismatches"])
sys.exit(0 if res["_total_mismatches"] == 0 else 1)
