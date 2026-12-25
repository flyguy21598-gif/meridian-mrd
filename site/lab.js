(() => {
  // =========================================================================
  // 1. Exact Pure-JS BLAKE3-256 (verified on load against official empty vector)
  // =========================================================================
  const IV = new Uint32Array([
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
  ]);
  const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
  const CHUNK_START = 1, CHUNK_END = 2, PARENT = 4, ROOT = 8;

  const rotr32 = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
  function g(s, a, b, c, d, mx, my) {
    s[a] = (s[a] + s[b] + mx) >>> 0;
    s[d] = rotr32(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0;
    s[b] = rotr32(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b] + my) >>> 0;
    s[d] = rotr32(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0;
    s[b] = rotr32(s[b] ^ s[c], 7);
  }
  function round(s, m) {
    g(s, 0, 4, 8, 12, m[0], m[1]);
    g(s, 1, 5, 9, 13, m[2], m[3]);
    g(s, 2, 6, 10, 14, m[4], m[5]);
    g(s, 3, 7, 11, 15, m[6], m[7]);
    g(s, 0, 5, 10, 15, m[8], m[9]);
    g(s, 1, 6, 11, 12, m[10], m[11]);
    g(s, 2, 7, 8, 13, m[12], m[13]);
    g(s, 3, 4, 9, 14, m[14], m[15]);
  }
  function compress(cv, blockWords, counter, blockLen, flags) {
    const s = new Uint32Array([
      cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
      IV[0], IV[1], IV[2], IV[3],
      counter >>> 0, Math.floor(counter / 4294967296) >>> 0, blockLen >>> 0, flags >>> 0,
    ]);
    let m = Uint32Array.from(blockWords);
    for (let r = 0; r < 7; r++) {
      round(s, m);
      if (r < 6) {
        const nm = new Uint32Array(16);
        for (let i = 0; i < 16; i++) nm[i] = m[MSG_PERM[i]];
        m = nm;
      }
    }
    for (let i = 0; i < 8; i++) {
      s[i] ^= s[i + 8];
      s[i + 8] ^= cv[i];
    }
    return s;
  }
  function wordsFromLE(bytes) {
    const w = new Uint32Array(16);
    for (let i = 0; i < bytes.length; i++) {
      w[i >> 2] |= bytes[i] << ((i & 3) * 8);
    }
    return w;
  }
  function blake3(inputBytes) {
    const data = inputBytes instanceof Uint8Array ? inputBytes : new TextEncoder().encode(inputBytes);
    const cvStack = [];
    let offset = 0;
    let chunkIdx = 0;
    const totalChunks = Math.max(1, Math.ceil(data.length / 1024));

    while (chunkIdx < totalChunks) {
      const end = Math.min(data.length, offset + 1024);
      const chunk = data.subarray(offset, end);
      let cv = Uint32Array.from(IV);
      const numBlocks = Math.max(1, Math.ceil(chunk.length / 64));
      for (let b = 0; b < numBlocks; b++) {
        const bs = b * 64;
        const be = Math.min(chunk.length, bs + 64);
        const bw = wordsFromLE(chunk.subarray(bs, be));
        let fl = 0;
        if (b === 0) fl |= CHUNK_START;
        if (b === numBlocks - 1) fl |= CHUNK_END;
        if (totalChunks === 1 && b === numBlocks - 1) fl |= ROOT;
        const out = compress(cv, bw, chunkIdx, be - bs, fl);
        cv = out.subarray(0, 8);
      }
      cvStack.push(cv);
      chunkIdx++;
      offset = end;
      let total = chunkIdx;
      while ((total & 1) === 0 && cvStack.length >= 2 && chunkIdx < totalChunks) {
        const right = cvStack.pop();
        const left = cvStack.pop();
        const bw = new Uint32Array(16);
        bw.set(left, 0);
        bw.set(right, 8);
        cvStack.push(compress(IV, bw, 0, 64, PARENT).subarray(0, 8));
        total >>= 1;
      }
    }
    while (cvStack.length > 1) {
      const right = cvStack.pop();
      const left = cvStack.pop();
      const bw = new Uint32Array(16);
      bw.set(left, 0);
      bw.set(right, 8);
      const fl = cvStack.length === 0 ? (PARENT | ROOT) : PARENT;
      cvStack.push(compress(IV, bw, 0, 64, fl).subarray(0, 8));
    }
    const outBytes = new Uint8Array(32);
    const rootCv = cvStack[0];
    for (let i = 0; i < 8; i++) {
      outBytes[i * 4] = rootCv[i] & 0xff;
      outBytes[i * 4 + 1] = (rootCv[i] >>> 8) & 0xff;
      outBytes[i * 4 + 2] = (rootCv[i] >>> 16) & 0xff;
      outBytes[i * 4 + 3] = (rootCv[i] >>> 24) & 0xff;
    }
    return outBytes;
  }

  const toHex = (u8) => Array.from(u8).map((b) => b.toString(16).padStart(2, "0")).join("");
  const encUtf8 = (s) => new TextEncoder().encode(s);
  function u32LE(n) {
    return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
  }
  function concatBytes(parts) {
    const total = parts.reduce((a, p) => a + p.length, 0);
    const out = new Uint8Array(total);
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  }
  // Exact match to crates/meridian-crypto/src/hash.rs::hash_domain
  function hashDomain(domain, payload) {
    const d = encUtf8(domain);
    const p = payload instanceof Uint8Array ? payload : encUtf8(payload);
    return blake3(concatBytes([u32LE(d.length), d, p]));
  }

  // =========================================================================
  // 2. Exact Extended Binary Golay [24, 12, 8] (matches fuzzy_unlock.rs)
  // =========================================================================
  const GOLAY_B = [
    0xDC5, 0xB8B, 0x717, 0xE2D, 0xC5B, 0x8B7,
    0x16F, 0x2DD, 0x5B9, 0xB71, 0x6E3, 0xFFE,
  ];
  const popcount = (x) => {
    let c = 0;
    for (let v = x >>> 0; v; v &= v - 1) c++;
    return c;
  };
  function golay24Encode(m) {
    const msg = m & 0x0FFF;
    let parity = 0;
    for (let i = 0; i < 12; i++) {
      if ((msg >> (11 - i)) & 1) parity ^= GOLAY_B[i];
    }
    return ((msg << 12) | parity) >>> 0;
  }
  function golay24Syndrome(r) {
    const hi = (r >>> 12) & 0x0FFF;
    const lo = r & 0x0FFF;
    let s = lo;
    for (let i = 0; i < 12; i++) {
      if ((hi >> (11 - i)) & 1) s ^= GOLAY_B[i];
    }
    return s & 0x0FFF;
  }
  function golay24Decode(r) {
    r &= 0x00FFFFFF;
    const s = golay24Syndrome(r);
    if (popcount(s) <= 3) return ((r ^ s) >>> 12) & 0x0FFF;
    for (let i = 0; i < 12; i++) {
      const si = s ^ GOLAY_B[i];
      if (popcount(si) <= 2) return ((r ^ (1 << (23 - i)) ^ si) >>> 12) & 0x0FFF;
    }
    // Dual syndrome s2 = B * s^T
    let s2 = 0;
    for (let i = 0; i < 12; i++) {
      if ((s >> (11 - i)) & 1) s2 ^= GOLAY_B[i];
    }
    if (popcount(s2) <= 3) return ((r ^ (s2 << 12)) >>> 12) & 0x0FFF;
    for (let i = 0; i < 12; i++) {
      const s2i = s2 ^ GOLAY_B[i];
      if (popcount(s2i) <= 2) return ((r ^ (s2i << 12) ^ (1 << (11 - i))) >>> 12) & 0x0FFF;
    }
    return null;
  }

  // Self-test on startup
  const emptyVec = toHex(blake3(new Uint8Array(0)));
  const blake3Ok = emptyVec === "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
  const golayCw = golay24Encode(0x5A3);
  const golayOk = golay24Decode(golayCw ^ 0b101000010000000000000000) === 0x5A3;
  const selfEl = document.getElementById("selftest-status");
  if (blake3Ok && golayOk) {
    selfEl.innerHTML =
      "<strong>Client-Side Self-Test Passed:</strong> Official BLAKE3-256 empty vector (<code>af1349b9...3262</code>) and Golay <code>[24,12,8]</code> 3-bit error correction verified locally in your browser.";
  } else {
    selfEl.textContent = "Self-test failed — check browser console.";
  }

  // =========================================================================
  // 3. Panel 1: Golay [24, 12, 8] Fuzzy Enclave UI
  // =========================================================================
  const ORIG_MSG = 0x5A3;
  const ORIG_CW = golay24Encode(ORIG_MSG);
  let errorMask = 0;
  let saltHex = "8c2f41a90e7b63d2c1f8459e30a712b4";

  const bitsContainer = document.getElementById("golay-bits");
  function renderGolay() {
    const received = (ORIG_CW ^ errorMask) >>> 0;
    const errs = popcount(errorMask);
    const syn = golay24Syndrome(received);
    const dec = golay24Decode(received);

    bitsContainer.innerHTML = "";
    for (let bit = 23; bit >= 0; bit--) {
      const val = (received >>> bit) & 1;
      const flipped = ((errorMask >>> bit) & 1) === 1;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "bit-cell" + (bit < 12 ? " parity" : "") + (flipped ? " flipped" : "");
      btn.textContent = String(val);
      btn.title = `Bit ${bit} (${bit >= 12 ? "Message" : "Parity"})${flipped ? " — FLIPPED" : ""}`;
      btn.addEventListener("click", () => {
        errorMask = (errorMask ^ (1 << bit)) >>> 0;
        renderGolay();
      });
      bitsContainer.appendChild(btn);
    }

    document.getElementById("golay-errors").textContent = `${errs} / 24 bits`;
    document.getElementById("golay-syndrome").textContent =
      `0x${syn.toString(16).padStart(3, "0").toUpperCase()} (wt ${popcount(syn)})`;
    document.getElementById("golay-salt").textContent = saltHex;

    const recEl = document.getElementById("golay-recovered");
    const verEl = document.getElementById("golay-verdict");
    const keyEl = document.getElementById("golay-key");
    if (dec !== null && dec === ORIG_MSG) {
      recEl.textContent = `0x${dec.toString(16).padStart(3, "0").toUpperCase()} (exact match)`;
      verEl.innerHTML = `<span class="tag tag-ok">UNLOCKED (≤3 bit errors)</span>`;
      const derived = hashDomain("meridian/fuzzy-unlock/v1", `R=${dec.toString(16)}|salt=${saltHex}`);
      keyEl.textContent = toHex(derived);
    } else if (dec === null) {
      recEl.textContent = "None (weight-4 detected)";
      verEl.innerHTML = `<span class="tag tag-warn">REJECTED (uncorrectable)</span>`;
      keyEl.textContent = "— enclave remains sealed —";
    } else {
      recEl.textContent = `0x${dec.toString(16).padStart(3, "0").toUpperCase()} (mismatch != 0x5A3)`;
      verEl.innerHTML = `<span class="tag tag-warn">REJECTED (AEAD tag mismatch)</span>`;
      keyEl.textContent = "— wrong key fails ChaCha20-Poly1305 AEAD tag —";
    }
  }

  function injectErrors(k) {
    errorMask = 0;
    const picked = new Set();
    while (picked.size < k) picked.add(Math.floor(Math.random() * 24));
    for (const b of picked) errorMask |= (1 << b);
    renderGolay();
  }

  document.getElementById("golay-reset").addEventListener("click", () => { errorMask = 0; renderGolay(); });
  document.getElementById("golay-flip-1").addEventListener("click", () => injectErrors(1));
  document.getElementById("golay-flip-2").addEventListener("click", () => injectErrors(2));
  document.getElementById("golay-flip-3").addEventListener("click", () => injectErrors(3));
  document.getElementById("golay-flip-4").addEventListener("click", () => injectErrors(4));
  document.getElementById("golay-rotate-salt").addEventListener("click", () => {
    const r = new Uint8Array(16);
    crypto.getRandomValues(r);
    saltHex = toHex(r);
    renderGolay();
  });
  renderGolay();

  // =========================================================================
  // 4. Panel 2: MIP-0003 No-Fallback Dynasty Vault Simulator
  // =========================================================================
  function renderVault() {
    const h = Number(document.getElementById("vault-height").value);
    const expiry = Number(document.getElementById("vault-expiry").value);
    const thresh = Number(document.getElementById("vault-threshold").value);
    const sunset = Number(document.getElementById("vault-sunset").value);
    const primary = document.getElementById("sig-primary").checked;
    const heirs = [0, 1, 2].filter((i) => document.getElementById(`sig-heir-${i}`).checked);

    document.getElementById("vault-height-label").textContent = h.toLocaleString();
    const policyCommit = toHex(hashDomain(
      "meridian/dynasty-vault/policy/v1",
      `expiry=${expiry}|M=${thresh}|N=3|sunset=${sunset}`
    ));
    document.getElementById("vault-commitment").textContent = policyCommit;

    let phase = "";
    let accepted = false;
    let reason = "";

    if (sunset > 0 && h >= sunset) {
      phase = "HARD SUNSET (PERMANENT BURN)";
      accepted = false;
      reason = `Height ${h.toLocaleString()} >= hard_sunset_height ${sunset.toLocaleString()}. No key or external trustee can ever spend these UTXOs.`;
    } else if (primary && heirs.length > 0) {
      phase = h < expiry ? "PRIMARY ACTIVE" : "LIVENESS EXPIRED";
      accepted = false;
      reason = "Witness cannot mix Primary and Heir signatures in the same spend.";
    } else if (h < expiry) {
      phase = "PRIMARY ACTIVE";
      if (primary) {
        accepted = true;
        reason = `Primary key spend valid while height ${h.toLocaleString()} < liveness_expiry ${expiry.toLocaleString()}.`;
      } else {
        accepted = false;
        reason = `Heirs are locked out until height ${expiry.toLocaleString()} (${(expiry - h).toLocaleString()} blocks remaining).`;
      }
    } else {
      phase = "LIVENESS EXPIRED (HEIR RECOVERY)";
      if (primary) {
        accepted = true;
        reason = "Primary owner can still sweep or reset the liveness timer before hard sunset.";
      } else if (heirs.length >= thresh) {
        accepted = true;
        reason = `${heirs.length} distinct enrolled heir(s) [#${heirs.join(", #")}] satisfy ${thresh}-of-3 threshold after liveness expiry.`;
      } else {
        accepted = false;
        reason = `Only ${heirs.length} heir signature(s) provided; requires at least ${thresh} distinct enrolled heirs.`;
      }
    }

    document.getElementById("vault-phase").textContent = phase;
    document.getElementById("vault-verdict").innerHTML = accepted
      ? `<span class="tag tag-ok">SPEND ACCEPTED</span>`
      : `<span class="tag tag-warn">SPEND REJECTED</span>`;
    document.getElementById("vault-reason").textContent = reason;
  }

  ["vault-height", "vault-expiry", "vault-threshold", "vault-sunset", "sig-primary", "sig-heir-0", "sig-heir-1", "sig-heir-2"]
    .forEach((id) => document.getElementById(id).addEventListener("input", renderVault));
  renderVault();

  // =========================================================================
  // 5. Panel 3: BLAKE3 Merkle Proof + Exact 256-Bit block_work + Monetary Tail
  // =========================================================================
  function buildMerkleTree(leaves) {
    if (leaves.length === 0) return { root: hashDomain("meridian/merkle/empty/v1", new Uint8Array(0)), levels: [] };
    const levels = [leaves.map((l) => hashDomain("meridian/merkle/leaf/v1", l))];
    while (levels[levels.length - 1].length > 1) {
      const cur = levels[levels.length - 1];
      const nxt = [];
      for (let i = 0; i < cur.length; i += 2) {
        if (i + 1 < cur.length) {
          nxt.push(hashDomain("meridian/merkle/node/v1", concatBytes([cur[i], cur[i + 1]])));
        } else {
          nxt.push(hashDomain("meridian/merkle/promote/v1", cur[i]));
        }
      }
      levels.push(nxt);
    }
    return { root: levels[levels.length - 1][0], levels };
  }

  function renderMerkle() {
    const lines = document.getElementById("merkle-txs").value.split("\n").map((s) => s.trim()).filter(Boolean);
    const idxSel = document.getElementById("merkle-idx");
    const prevIdx = Number(idxSel.value || 0);
    idxSel.innerHTML = "";
    lines.forEach((l, i) => {
      const opt = document.createElement("option");
      opt.value = String(i);
      opt.textContent = `#${i}: ${l.slice(0, 32)}`;
      idxSel.appendChild(opt);
    });
    const idx = Math.min(prevIdx, Math.max(0, lines.length - 1));
    idxSel.value = String(idx);

    const leaves = lines.map((l) => hashDomain("meridian/tx/v1", l));
    const { root, levels } = buildMerkleTree(leaves);

    // Build inclusion proof for idx
    const proof = [];
    let pos = idx;
    for (let lv = 0; lv < levels.length - 1; lv++) {
      const cur = levels[lv];
      if ((pos & 1) === 0) {
        if (pos + 1 < cur.length) proof.push({ side: "R", hash: cur[pos + 1] });
        else proof.push({ side: "P", hash: null });
      } else {
        proof.push({ side: "L", hash: cur[pos - 1] });
      }
      pos >>= 1;
    }

    // Independently verify proof
    const tamper = document.getElementById("merkle-tamper").checked;
    let leaf = Uint8Array.from(leaves[idx] || new Uint8Array(32));
    if (tamper && leaf.length > 0) leaf[0] ^= 0xff;
    let acc = hashDomain("meridian/merkle/leaf/v1", leaf);
    for (const step of proof) {
      if (step.side === "R") acc = hashDomain("meridian/merkle/node/v1", concatBytes([acc, step.hash]));
      else if (step.side === "L") acc = hashDomain("meridian/merkle/node/v1", concatBytes([step.hash, acc]));
      else acc = hashDomain("meridian/merkle/promote/v1", acc);
    }

    const ok = toHex(acc) === toHex(root);
    document.getElementById("merkle-root").textContent = toHex(root);
    document.getElementById("merkle-steps").textContent = `${proof.length} step(s) [${proof.map((s) => s.side).join(" → ")}]`;
    document.getElementById("merkle-verdict").innerHTML = ok
      ? `<span class="tag tag-ok">PROOF VALID (root matches bit-for-bit)</span>`
      : `<span class="tag tag-warn">PROOF REJECTED (tampered leaf)</span>`;
  }
  ["merkle-txs", "merkle-idx", "merkle-tamper"].forEach((id) =>
    document.getElementById(id).addEventListener("input", renderMerkle)
  );
  renderMerkle();

  // Exact 256-bit block_work(bits)
  function bitsToTargetBigInt(bits) {
    const exp = (bits >>> 24) & 0xff;
    const man = BigInt(bits & 0x007fffff);
    if (exp === 0 || man === 0n) return 0n;
    if (exp <= 3) return man >> BigInt(8 * (3 - exp));
    if (exp > 32) return (1n << 256n) - 1n;
    return man << BigInt(8 * (exp - 3));
  }
  function renderWork() {
    const raw = document.getElementById("work-bits").value.trim();
    const bits = Number(raw);
    const out = document.getElementById("work-val");
    if (!Number.isInteger(bits) || bits < 0 || bits > 0xffffffff) {
      out.textContent = "Invalid u32 hex (try 0x1f0fffff)";
      return;
    }
    const t = bitsToTargetBigInt(bits >>> 0);
    if (t === 0n) {
      out.textContent = "0 (invalid zero target)";
      return;
    }
    const work = (1n << 256n) / (t + 1n);
    out.textContent = `${work.toLocaleString()} expected hashes`;
  }
  document.getElementById("work-bits").addEventListener("input", renderWork);
  renderWork();

  // Exact integer consensus_block_subsidy(height, trailing_avg_fees_arcs)
  const ARCS = 100_000_000n;
  const DECAY_EPOCH = 262_800n;
  const MIN_TAIL = 50_000_000n;
  const MAX_TAIL = 200_000_000n;
  const TARGET_FEES = 150_000_000n;

  function formatMrd(arcs) {
    const whole = arcs / ARCS;
    const frac = (arcs % ARCS).toString().padStart(8, "0").slice(0, 4);
    return `${whole}.${frac} MRD`;
  }
  function renderMonetary() {
    const h = BigInt(document.getElementById("mon-height").value);
    const fees = BigInt(document.getElementById("mon-fees").value);
    document.getElementById("mon-height-label").textContent = Number(h).toLocaleString();
    document.getElementById("mon-year-label").textContent = (Number(h) / 525600).toFixed(1);
    document.getElementById("mon-fees-label").textContent = formatMrd(fees);

    if (h === 0n) {
      document.getElementById("mon-phase1").textContent = "0.0000 MRD (zero premine)";
      document.getElementById("mon-tail").textContent = "—";
      document.getElementById("mon-subsidy").textContent = "0.0000 MRD (Genesis)";
      return;
    }
    const epoch = (h - 1n) / DECAY_EPOCH;
    let smooth = 50n * ARCS;
    if (epoch > 200n) smooth = 0n;
    else {
      for (let i = 0n; i < epoch; i++) {
        smooth = (smooth * 92n) / 100n;
        if (smooth === 0n) break;
      }
    }
    let tail = MIN_TAIL;
    if (fees < TARGET_FEES) {
      const reduction = ((MAX_TAIL - MIN_TAIL) * fees) / TARGET_FEES;
      tail = MAX_TAIL - reduction;
    }
    const subsidy = smooth > tail ? smooth : tail;
    document.getElementById("mon-phase1").textContent = formatMrd(smooth);
    document.getElementById("mon-tail").textContent = formatMrd(tail);
    document.getElementById("mon-subsidy").textContent = `${formatMrd(subsidy)} (${subsidy.toLocaleString()} arcs)`;
  }
  ["mon-height", "mon-fees"].forEach((id) =>
    document.getElementById(id).addEventListener("input", renderMonetary)
  );
  renderMonetary();
})();
