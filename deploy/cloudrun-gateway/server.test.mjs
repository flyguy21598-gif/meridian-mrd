import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createGatewayServer } from "./server.mjs";

function makeDigest(overrides = {}) {
  return {
    git_commit: "8a5f920ce82d",
    node_id: "do-seed-test",
    preset: "public-testnet",
    height: 4650,
    tip_hash: "aa".repeat(32),
    cumulative_work: "10050000000",
    total_supply_arcs: 23250000000000,
    utxo_count: 4650,
    utxo_set_sha256: "bb".repeat(32),
    checkpoint_height: 4644,
    checkpoint_hash: "cc".repeat(32),
    reorg_count: 1,
    ...overrides,
  };
}

async function startMockSeed(handler) {
  const srv = http.createServer(handler);
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => srv.close(resolve)),
  };
}

async function startGateway(upstreams, opts = {}) {
  const srv = createGatewayServer(upstreams, { upstreamTimeoutMs: 1000, maxStaleBlocks: 2, ...opts });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();
  return {
    url: `http://127.0.0.1:${port}`,
    close: () => new Promise((resolve) => srv.close(resolve)),
  };
}

test("synchronized upstreams return HTTP 200 and synchronized_exact_state_match", async () => {
  const s1 = await startMockSeed((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(makeDigest({ node_id: "do-seed-nyc3" })));
  });
  const s2 = await startMockSeed((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(makeDigest({ node_id: "do-seed-sfo2" })));
  });
  const gw = await startGateway({
    nyc3: { id: "do-seed-nyc3", region: "nyc3", role: "authoritative-persistent-seed", baseUrl: s1.url },
    sfo2: { id: "do-seed-sfo2", region: "sfo2", role: "authoritative-persistent-seed", baseUrl: s2.url },
  });
  try {
    const r = await fetch(`${gw.url}/api/v1/gateway/status`);
    assert.equal(r.status, 200);
    const body = await r.json();
    assert.equal(body.gateway_role, "stateless-explorer");
    assert.equal(body.is_validator, false);
    assert.equal(body.consensus_agreement, "synchronized_exact_state_match");
    assert.equal(body.upstreams.nyc3.freshness, "fresh");
    assert.equal(body.upstreams.sfo2.freshness, "fresh");
  } finally {
    await gw.close();
    await s1.close();
    await s2.close();
  }
});

test("stale upstream (>MAX_STALE_BLOCKS behind) is flagged unsynchronized/lagging", async () => {
  const s1 = await startMockSeed((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(makeDigest({ node_id: "do-seed-nyc3", height: 4700 })));
  });
  const s2 = await startMockSeed((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(makeDigest({ node_id: "do-seed-sfo2", height: 4690 })));
  });
  const gw = await startGateway({
    nyc3: { id: "do-seed-nyc3", region: "nyc3", role: "authoritative-persistent-seed", baseUrl: s1.url },
    sfo2: { id: "do-seed-sfo2", region: "sfo2", role: "authoritative-persistent-seed", baseUrl: s2.url },
  });
  try {
    const r = await fetch(`${gw.url}/api/v1/gateway/status`);
    assert.equal(r.status, 200);
    const body = await r.json();
    assert.equal(body.consensus_agreement, "degraded_partial_quorum");
    assert.equal(body.upstreams.nyc3.freshness, "fresh");
    assert.equal(body.upstreams.sfo2.freshness, "lagging");
    assert.equal(body.upstreams.sfo2.status, "unsynchronized");
    assert.equal(body.upstreams.sfo2.blocks_behind_max, 10);
  } finally {
    await gw.close();
    await s1.close();
    await s2.close();
  }
});

test("inconsistent UTXO digests at same height return HTTP 503 state_divergence_detected", async () => {
  const s1 = await startMockSeed((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(makeDigest({ node_id: "do-seed-nyc3", utxo_set_sha256: "11".repeat(32) })));
  });
  const s2 = await startMockSeed((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(makeDigest({ node_id: "do-seed-sfo2", utxo_set_sha256: "22".repeat(32) })));
  });
  const gw = await startGateway({
    nyc3: { id: "do-seed-nyc3", region: "nyc3", role: "authoritative-persistent-seed", baseUrl: s1.url },
    sfo2: { id: "do-seed-sfo2", region: "sfo2", role: "authoritative-persistent-seed", baseUrl: s2.url },
  });
  try {
    const r = await fetch(`${gw.url}/api/v1/gateway/status`);
    assert.equal(r.status, 503);
    const body = await r.json();
    assert.equal(body.consensus_agreement, "state_divergence_detected");
  } finally {
    await gw.close();
    await s1.close();
    await s2.close();
  }
});

test("unavailable upstreams and height=0 cold-start nodes return explicit HTTP 503", async () => {
  const heightZeroSeed = await startMockSeed((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(makeDigest({ node_id: "do-seed-nyc3", height: 0, utxo_count: 0 })));
  });
  const gw = await startGateway({
    nyc3: { id: "do-seed-nyc3", region: "nyc3", role: "authoritative-persistent-seed", baseUrl: heightZeroSeed.url },
    sfo2: { id: "do-seed-sfo2", region: "sfo2", role: "authoritative-persistent-seed", baseUrl: "http://127.0.0.1:1" },
  });
  try {
    const statusRes = await fetch(`${gw.url}/api/v1/gateway/status`);
    assert.equal(statusRes.status, 503);
    const statusBody = await statusRes.json();
    assert.equal(statusBody.consensus_agreement, "unavailable");
    assert.equal(statusBody.upstreams.nyc3.status, "unsynchronized");
    assert.equal(statusBody.upstreams.sfo2.status, "unavailable");

    // Per-seed passthrough MUST refuse to relay height=0 as HTTP 200
    const zeroPass = await fetch(`${gw.url}/seeds/nyc3/api/v1/state/digest`);
    assert.equal(zeroPass.status, 503);
    const zeroBody = await zeroPass.json();
    assert.equal(zeroBody.status, "unsynchronized");

    const downPass = await fetch(`${gw.url}/seeds/sfo2/api/v1/state/digest`);
    assert.equal(downPass.status, 503);
  } finally {
    await gw.close();
    await heightZeroSeed.close();
  }
});

test("gateway instance replacement immediately serves synchronized state with zero local state", async () => {
  const s1 = await startMockSeed((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(makeDigest({ node_id: "do-seed-nyc3", height: 4800 })));
  });
  const s2 = await startMockSeed((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(makeDigest({ node_id: "do-seed-sfo2", height: 4800 })));
  });
  const upstreams = {
    nyc3: { id: "do-seed-nyc3", region: "nyc3", role: "authoritative-persistent-seed", baseUrl: s1.url },
    sfo2: { id: "do-seed-sfo2", region: "sfo2", role: "authoritative-persistent-seed", baseUrl: s2.url },
  };
  const gw1 = await startGateway(upstreams);
  const r1 = await (await fetch(`${gw1.url}/api/v1/state/digest`)).json();
  await gw1.close(); // Terminate instance #1 completely

  // Cold-start brand-new replacement instance #2
  const gw2 = await startGateway(upstreams);
  try {
    const r2Res = await fetch(`${gw2.url}/api/v1/state/digest`);
    assert.equal(r2Res.status, 200);
    const r2 = await r2Res.json();
    assert.equal(r2.consensus_agreement, "synchronized_exact_state_match");
    assert.equal(r2.upstreams.nyc3.digest.height, 4800);
    assert.equal(r2.upstreams.nyc3.digest.utxo_set_sha256, r1.upstreams.nyc3.digest.utxo_set_sha256);
  } finally {
    await gw2.close();
    await s1.close();
    await s2.close();
  }
});
