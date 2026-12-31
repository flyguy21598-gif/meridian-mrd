/// Self-contained, zero-CDN, mobile-friendly, multilingual Web Suite served directly by `meridian-node`:
/// 1) Block Explorer (live chain, blocks, transactions, SPV Merkle proof verifier)
/// 2) Web Wallet & Merchant QR Payment Interface (key generation, payment sending, QR invoice)
/// 3) Read-Only Administrative Diagnostics Dashboard (peers, mempool, reorgs, governance signaling;
///    explicitly incapable of overriding consensus rules)
pub const WEB_UI_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Meridian (MRD) — Autonomous Global Monetary Network</title>
<style>
  :root {
    --bg: #0b0f17;
    --panel: #131a26;
    --panel-2: #192233;
    --border: #263248;
    --text: #e6edf7;
    --muted: #8ea0bc;
    --accent: #38bdf8;
    --accent-2: #34d399;
    --warn: #fbbf24;
    --danger: #f87171;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text);
    line-height: 1.5;
  }
  header {
    background: linear-gradient(135deg, #0f172a 0%, #172554 100%);
    border-bottom: 1px solid var(--border);
    padding: 16px 24px;
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 36px; height: 36px; border-radius: 50%;
    border: 2px solid var(--accent); display: grid; place-items: center;
    font-weight: 800; color: var(--accent); font-size: 16px;
  }
  .brand h1 { margin: 0; font-size: 18px; letter-spacing: 0.4px; }
  .brand small { color: var(--muted); font-size: 12px; display: block; }
  .controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .badge {
    font-size: 11px; padding: 4px 10px; border-radius: 999px;
    background: rgba(251, 191, 36, 0.14); color: var(--warn); border: 1px solid rgba(251,191,36,0.35);
    font-weight: 600;
  }
  .badge.ok { background: rgba(52,211,153,0.14); color: var(--accent-2); border-color: rgba(52,211,153,0.35); }
  select, input, textarea, button {
    font-family: inherit; font-size: 13px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--panel-2); color: var(--text);
    padding: 8px 10px;
  }
  button {
    cursor: pointer; font-weight: 600; background: var(--accent); color: #06121f; border: none;
  }
  button.secondary { background: var(--panel-2); color: var(--text); border: 1px solid var(--border); }
  button:hover { opacity: 0.92; }
  nav {
    display: flex; gap: 8px; padding: 12px 24px; border-bottom: 1px solid var(--border);
    background: var(--panel); overflow-x: auto;
  }
  nav button {
    background: transparent; color: var(--muted); border: 1px solid transparent; padding: 7px 14px;
  }
  nav button.active {
    background: var(--panel-2); color: var(--accent); border-color: var(--border);
  }
  main { max-width: 1200px; margin: 0 auto; padding: 20px 24px 48px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 20px; }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 16px;
  }
  .card h3 { margin: 0 0 8px; font-size: 13px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.6px; }
  .stat { font-size: 22px; font-weight: 700; font-family: var(--mono); }
  .sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 12px; }
  .mono { font-family: var(--mono); font-size: 12px; word-break: break-all; }
  .section { display: none; }
  .section.active { display: block; }
  .row { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
  .form-group { margin-bottom: 12px; }
  .form-group label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }
  .form-group input, .form-group textarea { width: 100%; }
  pre {
    background: #070b11; border: 1px solid var(--border); border-radius: 8px;
    padding: 12px; overflow-x: auto; font-size: 12px; font-family: var(--mono);
  }
  .notice {
    border-left: 3px solid var(--warn); background: rgba(251,191,36,0.08);
    padding: 10px 14px; border-radius: 6px; font-size: 12px; color: #fde68a; margin-bottom: 16px;
  }
  .qr-box {
    display: inline-block; background: #fff; padding: 12px; border-radius: 8px; margin-top: 10px;
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="logo">M</div>
    <div>
      <h1>MERIDIAN <span style="color:var(--accent)">(MRD)</span></h1>
      <small id="t-subtitle">Autonomous Global Monetary Network • Testnet</small>
    </div>
  </div>
  <div class="controls">
    <span class="badge" id="mainnet-guard">MAINNET BLOCKED — TESTNET ONLY</span>
    <span class="badge ok" id="consensus-guard">READ-ONLY DIAGNOSTICS</span>
    <select id="lang-select" aria-label="Language">
      <option value="en">English</option>
      <option value="es">Español</option>
      <option value="fr">Français</option>
      <option value="zh">中文</option>
      <option value="ar">العربية</option>
    </select>
    <button class="secondary" onclick="refreshAll()">↻ Refresh</button>
  </div>
</header>

<nav>
  <button class="active" data-tab="explorer" onclick="switchTab('explorer')" id="t-nav-explorer">Block Explorer</button>
  <button data-tab="wallet" onclick="switchTab('wallet')" id="t-nav-wallet">Wallet &amp; Payments</button>
  <button data-tab="merchant" onclick="switchTab('merchant')" id="t-nav-merchant">Merchant QR &amp; SPV</button>
  <button data-tab="diagnostics" onclick="switchTab('diagnostics')" id="t-nav-diag">Diagnostics (Read-Only)</button>
</nav>

<main>
  <div class="grid">
    <div class="card"><h3 id="t-height">Block Height</h3><div class="stat" id="s-height">—</div><div class="sub mono" id="s-tip">—</div></div>
    <div class="card"><h3 id="t-supply">Issued Supply</h3><div class="stat" id="s-supply">—</div><div class="sub" id="s-utxos">— UTXOs</div></div>
    <div class="card"><h3 id="t-mempool">Mempool</h3><div class="stat" id="s-mempool">—</div><div class="sub" id="s-feerate">—</div></div>
    <div class="card"><h3 id="t-peers">P2P Peers</h3><div class="stat" id="s-peers">—</div><div class="sub" id="s-reorgs">Reorgs: —</div></div>
  </div>

  <!-- EXPLORER TAB -->
  <section id="tab-explorer" class="section active">
    <div class="card" style="margin-bottom:16px">
      <h3 id="t-recent-blocks">Recent Blocks</h3>
      <div style="overflow-x:auto">
        <table>
          <thead><tr><th>Height</th><th>Hash</th><th>Txs</th><th>Bits</th><th>PoW Algo</th><th>Timestamp</th></tr></thead>
          <tbody id="blocks-tbody"></tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h3 id="t-lookup">Lookup Block, Transaction, or Address</h3>
      <div style="display:flex; gap:8px; flex-wrap:wrap">
        <input id="search-input" style="flex:1; min-width:240px" placeholder="Enter txid, block hash, height, or tmrd1... address" />
        <button onclick="runSearch()">Inspect</button>
      </div>
      <pre id="search-result" style="margin-top:12px; display:none"></pre>
    </div>
  </section>

  <!-- WALLET TAB -->
  <section id="tab-wallet" class="section">
    <div class="row">
      <div class="card">
        <h3 id="t-create-wallet">Create Encrypted Wallet (Argon2id + ChaCha20-Poly1305)</h3>
        <div class="form-group">
          <label>Passphrase</label>
          <input id="w-pass" type="password" placeholder="Enter strong passphrase" />
        </div>
        <button onclick="createWallet()">Generate Encrypted Keystore</button>
        <pre id="w-created" style="margin-top:12px; display:none"></pre>
      </div>
      <div class="card">
        <h3 id="t-send-mrd">Send Meridian (MRD)</h3>
        <div class="form-group">
          <label>Keystore JSON (from generated wallet)</label>
          <textarea id="s-keystore" rows="4" placeholder='{"version":1,...}'></textarea>
        </div>
        <div class="form-group"><label>Passphrase</label><input id="s-pass" type="password" /></div>
        <div class="form-group"><label>Recipient Address (tmrd1...)</label><input id="s-to" /></div>
        <div class="form-group"><label>Amount (MRD)</label><input id="s-amount" type="number" step="0.0001" value="1.0" /></div>
        <button onclick="sendPayment()">Sign &amp; Broadcast Transaction</button>
        <pre id="s-result" style="margin-top:12px; display:none"></pre>
      </div>
    </div>
  </section>

  <!-- MERCHANT QR & SPV TAB -->
  <section id="tab-merchant" class="section">
    <div class="row">
      <div class="card">
        <h3>Merchant Payment Request &amp; QR Matrix</h3>
        <div class="form-group"><label>Merchant Address (tmrd1...)</label><input id="m-addr" /></div>
        <div class="form-group"><label>Amount (MRD)</label><input id="m-amt" type="number" step="0.01" value="2.5" /></div>
        <div class="form-group"><label>Invoice Memo</label><input id="m-memo" value="Order #1042" /></div>
        <button onclick="generateInvoice()">Generate Payment URI &amp; QR</button>
        <div id="m-output" style="margin-top:12px"></div>
      </div>
      <div class="card">
        <h3>Lightweight SPV Merkle Inclusion Proof</h3>
        <div class="form-group"><label>Transaction ID (txid)</label><input id="spv-txid" placeholder="64-char hex txid" /></div>
        <button onclick="fetchSpvProof()">Fetch &amp; Verify Merkle Proof</button>
        <pre id="spv-output" style="margin-top:12px; display:none"></pre>
      </div>
    </div>
  </section>

  <!-- READ-ONLY DIAGNOSTICS TAB -->
  <section id="tab-diagnostics" class="section">
    <div class="notice">
      <strong>Consensus Immutability Guarantee:</strong> This diagnostics dashboard is strictly read-only with respect to monetary policy and consensus rules. No administrator, developer, or UI button can mint currency, alter difficulty, confiscate balances, or override block validation.
    </div>
    <div class="row">
      <div class="card">
        <h3>Network Peers &amp; DoS Protection</h3>
        <pre id="d-peers">Loading...</pre>
      </div>
      <div class="card">
        <h3>Governance Version-Bit Signaling</h3>
        <pre id="d-gov">Loading...</pre>
      </div>
    </div>
    <div class="card" style="margin-top:16px">
      <h3>Node Runtime &amp; Protocol Specification Summary</h3>
      <pre id="d-info">Loading...</pre>
    </div>
  </section>
</main>

<script>
let CURRENT_PRESET_LABEL = 'Testnet';
let CURRENT_GIT_COMMIT = '';
const I18N = {
  en: { subtitle: "Autonomous Global Monetary Network", explorer: "Block Explorer", wallet: "Wallet & Payments", merchant: "Merchant QR & SPV", diag: "Diagnostics (Read-Only)", height: "Block Height", supply: "Issued Supply", mempool: "Mempool", peers: "P2P Peers" },
  es: { subtitle: "Red Monetaria Global Autónoma", explorer: "Explorador de Bloques", wallet: "Billetera y Pagos", merchant: "QR Comerciante y SPV", diag: "Diagnóstico (Solo Lectura)", height: "Altura de Bloque", supply: "Suministro Emitido", mempool: "Mempool", peers: "Pares P2P" },
  fr: { subtitle: "Réseau Monétaire Mondial Autonome", explorer: "Explorateur de Bloques", wallet: "Portefeuille et Paiements", merchant: "QR Marchand et SPV", diag: "Diagnostics (Lecture Seule)", height: "Hauteur de Bloc", supply: "Offre Émise", mempool: "Mempool", peers: "Pairs P2P" },
  zh: { subtitle: "自主全球货币网络", explorer: "区块浏览器", wallet: "钱包与支付", merchant: "商户二维码与SPV", diag: "只读诊断面板", height: "区块高度", supply: "已发行总量", mempool: "交易内存池", peers: "P2P节点" },
  ar: { subtitle: "الشبكة النقدية العالمية المستقلة", explorer: "مستكشف الكتل", wallet: "المحفظة والمدفوعات", merchant: "رمز التاجر و SPV", diag: "التشخيص (للقراءة فقط)", height: "ارتفاع الكتلة", supply: "المعروض المصدر", mempool: "ذاكرة المعاملات", peers: "أقران الشبكة" }
};

function renderSubtitle(lang) {
  const t = I18N[lang] || I18N.en;
  const commitPart = CURRENT_GIT_COMMIT ? ` • ${CURRENT_GIT_COMMIT}` : '';
  document.getElementById('t-subtitle').textContent = `${t.subtitle} • ${CURRENT_PRESET_LABEL}${commitPart}`;
}

document.getElementById('lang-select').addEventListener('change', (e) => {
  const lang = e.target.value;
  document.dir = lang === 'ar' ? 'rtl' : 'ltr';
  const t = I18N[lang] || I18N.en;
  renderSubtitle(lang);
  document.getElementById('t-nav-explorer').textContent = t.explorer;
  document.getElementById('t-nav-wallet').textContent = t.wallet;
  document.getElementById('t-nav-merchant').textContent = t.merchant;
  document.getElementById('t-nav-diag').textContent = t.diag;
  document.getElementById('t-height').textContent = t.height;
  document.getElementById('t-supply').textContent = t.supply;
  document.getElementById('t-mempool').textContent = t.mempool;
  document.getElementById('t-peers').textContent = t.peers;
});

function switchTab(name) {
  document.querySelectorAll('nav button').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.section').forEach(s => s.classList.toggle('active', s.id === 'tab-' + name));
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  const txt = await r.text();
  try { return { ok: r.ok, data: JSON.parse(txt) }; } catch { return { ok: r.ok, data: txt }; }
}

async function refreshAll() {
  const [infoR, blocksR, peersR, govR] = await Promise.all([
    api('/api/v1/info'), api('/api/v1/blocks?limit=15'), api('/api/v1/peers'), api('/api/v1/governance')
  ]);
  if (infoR.ok) {
    const d = infoR.data;
    const presetLabels = { 'public-testnet': 'Public Testnet', 'private-testnet': 'Private Testnet', 'fast-test': 'Fast Test' };
    CURRENT_PRESET_LABEL = presetLabels[d.preset] || d.preset || 'Testnet';
    CURRENT_GIT_COMMIT = d.git_commit || '';
    renderSubtitle(document.getElementById('lang-select').value);
    document.getElementById('s-height').textContent = d.tip.height;
    document.getElementById('s-tip').textContent = d.tip.hash.slice(0, 22) + '…';
    document.getElementById('s-supply').textContent = (d.tip.total_supply_arcs / 1e8).toFixed(4) + ' MRD';
    document.getElementById('s-utxos').textContent = d.tip.utxo_count + ' UTXOs';
    document.getElementById('s-mempool').textContent = d.tip.mempool_txs + ' txs';
    document.getElementById('s-feerate').textContent = 'Min fee: ' + d.recommended_fee_rate + ' arcs/B';
    document.getElementById('s-reorgs').textContent = 'Reorgs: ' + d.tip.reorg_count;
    document.getElementById('d-info').textContent = JSON.stringify(d, null, 2);
  }
  if (peersR.ok) {
    document.getElementById('s-peers').textContent = peersR.data.connected_peers;
    document.getElementById('d-peers').textContent = JSON.stringify(peersR.data, null, 2);
  }
  if (govR.ok) {
    document.getElementById('d-gov').textContent = JSON.stringify(govR.data, null, 2);
  }
  if (blocksR.ok) {
    const algos = { 1: 'mrd-memdag', 2: 'mrd-vwork', 3: 'mrd-hybrid' };
    document.getElementById('blocks-tbody').innerHTML = blocksR.data.map(b => `
      <tr>
        <td class="mono">${b.height}</td>
        <td class="mono">${b.hash.slice(0, 20)}…</td>
        <td>${b.tx_count}</td>
        <td class="mono">0x${b.bits.toString(16)}</td>
        <td>${algos[b.pow_algo] || b.pow_algo}</td>
        <td class="mono">${new Date(b.timestamp * 1000).toISOString().replace('T',' ').slice(0,19)}</td>
      </tr>`).join('');
  }
}

async function runSearch() {
  const q = document.getElementById('search-input').value.trim();
  const out = document.getElementById('search-result');
  out.style.display = 'block';
  if (!q) return;
  let res;
  if (/^\d+$/.test(q)) res = await api('/api/v1/block/height/' + q);
  else if (q.startsWith('tmrd1') || q.startsWith('mrd1')) res = await api('/api/v1/address/' + q);
  else {
    res = await api('/api/v1/tx/' + q);
    if (!res.ok) res = await api('/api/v1/block/hash/' + q);
  }
  out.textContent = JSON.stringify(res.data, null, 2);
}

async function createWallet() {
  const passphrase = document.getElementById('w-pass').value;
  const res = await api('/api/v1/wallet/create', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ passphrase })
  });
  const pre = document.getElementById('w-created');
  pre.style.display = 'block';
  pre.textContent = JSON.stringify(res.data, null, 2);
  if (res.ok && res.data.keystore) {
    document.getElementById('s-keystore').value = JSON.stringify(res.data.keystore);
    document.getElementById('m-addr').value = res.data.address;
  }
}

async function sendPayment() {
  const out = document.getElementById('s-result');
  out.style.display = 'block';
  try {
    const keystore = JSON.parse(document.getElementById('s-keystore').value);
    const passphrase = document.getElementById('s-pass').value;
    const to_address = document.getElementById('s-to').value.trim();
    const amount_mrd = parseFloat(document.getElementById('s-amount').value);
    const res = await api('/api/v1/wallet/send', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ keystore, passphrase, to_address, amount_arcs: Math.round(amount_mrd * 1e8) })
    });
    out.textContent = JSON.stringify(res.data, null, 2);
    refreshAll();
  } catch (e) {
    out.textContent = 'Error: ' + e.message;
  }
}

async function generateInvoice() {
  const address = document.getElementById('m-addr').value.trim();
  const amount_arcs = Math.round(parseFloat(document.getElementById('m-amt').value) * 1e8);
  const memo = document.getElementById('m-memo').value;
  const res = await api('/api/v1/merchant/invoice', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address, amount_arcs, memo })
  });
  const el = document.getElementById('m-output');
  if (res.ok) {
    el.innerHTML = `<div class="mono" style="margin-bottom:8px">${res.data.payment_uri}</div><div class="qr-box">${res.data.qr_svg}</div>`;
  } else {
    el.textContent = JSON.stringify(res.data);
  }
}

async function fetchSpvProof() {
  const txid = document.getElementById('spv-txid').value.trim();
  const res = await api('/api/v1/proof/' + txid);
  const pre = document.getElementById('spv-output');
  pre.style.display = 'block';
  pre.textContent = JSON.stringify(res.data, null, 2);
}

refreshAll();
setInterval(refreshAll, 5000);
</script>
</body>
</html>
"##;
