import http from "node:http";
import { pathToFileURL } from "node:url";

const DEFAULT_PORT = Number(process.env.PORT || 8080);
const DEFAULT_UPSTREAM_TIMEOUT_MS = Number(process.env.UPSTREAM_TIMEOUT_MS || 5000);
const DEFAULT_MAX_STALE_BLOCKS = Number(process.env.MAX_STALE_BLOCKS || 2);

export const DEFAULT_UPSTREAMS = {
  nyc3: {
    id: "do-seed-nyc3",
    region: "nyc3",
    role: "authoritative-persistent-seed",
    baseUrl: process.env.SEED_NYC3_URL || "http://104.236.10.219:18400",
  },
  sfo2: {
    id: "do-seed-sfo2",
    region: "sfo2",
    role: "authoritative-persistent-seed",
    baseUrl: process.env.SEED_SFO2_URL || "http://142.93.90.122:18400",
  },
};

const ALLOWED_SEED_PATHS = new Set([
  "/api/v1/info",
  "/api/v1/state/digest",
  "/api/v1/blocks",
  "/api/v1/headers",
  "/api/v1/mempool",
  "/api/v1/peers",
  "/api/v1/governance",
]);

function isAllowedExplorerReadPath(pathname) {
  if (pathname === "/" || ALLOWED_SEED_PATHS.has(pathname)) return true;
  if (pathname.startsWith("/api/v1/block/height/")) return true;
  if (pathname.startsWith("/api/v1/block/hash/")) return true;
  if (pathname.startsWith("/api/v1/tx/")) return true;
  if (pathname.startsWith("/api/v1/proof/")) return true;
  if (pathname.startsWith("/api/v1/address/")) return true;
  return false;
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const payload = JSON.stringify(obj, null, 2);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Meridian-Gateway-Role": "stateless-explorer",
    ...extraHeaders,
  });
  res.end(payload);
}

export function createGatewayServer(upstreams = DEFAULT_UPSTREAMS, opts = {}) {
  const timeoutMs = opts.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const maxStaleBlocks = opts.maxStaleBlocks ?? DEFAULT_MAX_STALE_BLOCKS;

  async function fetchJson(url) {
    const started = Date.now();
    const res = await fetch(url, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const latency_ms = Date.now() - started;
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${text.slice(0, 160)}`);
    }
    return { data: JSON.parse(text), latency_ms, http_status: res.status };
  }

  async function probeSeed(key, cfg) {
    const checked_at = new Date().toISOString();
    try {
      const { data, latency_ms } = await fetchJson(`${cfg.baseUrl}/api/v1/state/digest`);
      const height = Number(data?.height ?? 0);
      const utxoCount = Number(data?.utxo_count ?? 0);
      if (!Number.isFinite(height) || height === 0 || utxoCount === 0 || !data?.utxo_set_sha256) {
        return {
          seed_key: key,
          node_id: data?.node_id || cfg.id,
          region: cfg.region,
          role: cfg.role,
          status: "unsynchronized",
          checked_at,
          latency_ms,
          error: "upstream reported height=0 or empty UTXO set",
          digest: data,
        };
      }
      return {
        seed_key: key,
        node_id: data.node_id || cfg.id,
        region: cfg.region,
        role: cfg.role,
        status: "ok",
        checked_at,
        latency_ms,
        digest: data,
      };
    } catch (err) {
      return {
        seed_key: key,
        node_id: cfg.id,
        region: cfg.region,
        role: cfg.role,
        status: "unavailable",
        checked_at,
        latency_ms: null,
        error: err instanceof Error ? err.message : String(err),
        digest: null,
      };
    }
  }

  async function buildClusterStatus() {
    const checked_at = new Date().toISOString();
    const entries = await Promise.all(
      Object.entries(upstreams).map(([k, cfg]) => probeSeed(k, cfg))
    );
    const upstreamsMap = Object.fromEntries(entries.map((e) => [e.seed_key, e]));
    const healthy = entries.filter((e) => e.status === "ok");

    let maxHeight = 0;
    for (const h of healthy) {
      if (h.digest.height > maxHeight) maxHeight = h.digest.height;
    }

    for (const e of entries) {
      if (e.status === "ok") {
        e.blocks_behind_max = maxHeight - e.digest.height;
        e.freshness = e.blocks_behind_max <= maxStaleBlocks ? "fresh" : "lagging";
        if (e.freshness === "lagging") {
          e.status = "unsynchronized";
        }
      } else {
        e.blocks_behind_max = null;
        e.freshness = "unavailable";
      }
    }

    const fresh = entries.filter((e) => e.status === "ok" && e.freshness === "fresh");
    let agreement = "unavailable";
    let httpStatus = 503;

    if (fresh.length === 0) {
      agreement = "unavailable";
      httpStatus = 503;
    } else if (fresh.length < entries.length) {
      agreement = "degraded_partial_quorum";
      httpStatus = 200;
    } else {
      const [a, b] = fresh;
      const sameHeight = a.digest.height === b.digest.height;
      const sameTip = a.digest.tip_hash === b.digest.tip_hash;
      const sameUtxo = a.digest.utxo_set_sha256 === b.digest.utxo_set_sha256;
      const sameCheckpoint =
        a.digest.checkpoint_height === b.digest.checkpoint_height &&
        a.digest.checkpoint_hash === b.digest.checkpoint_hash;

      if (sameHeight && sameTip && sameUtxo && sameCheckpoint) {
        agreement = "synchronized_exact_state_match";
        httpStatus = 200;
      } else if (sameHeight && (!sameTip || !sameUtxo || !sameCheckpoint)) {
        agreement = "state_divergence_detected";
        httpStatus = 503;
      } else {
        agreement = "propagating_within_window";
        httpStatus = 200;
      }
    }

    return {
      httpStatus,
      body: {
        gateway_role: "stateless-explorer",
        is_validator: false,
        checked_at,
        authoritative_seed_count: entries.length,
        fresh_seed_count: fresh.length,
        consensus_agreement: agreement,
        upstreams: upstreamsMap,
      },
    };
  }

  async function proxyToSeed(req, res, seedKey, targetPathAndQuery) {
    const cfg = upstreams[seedKey];
    if (!cfg) {
      return sendJson(res, 404, { error: `unknown seed '${seedKey}'`, known_seeds: Object.keys(upstreams) });
    }
    const urlObj = new URL(targetPathAndQuery, "http://localhost");
    if (!isAllowedExplorerReadPath(urlObj.pathname)) {
      return sendJson(res, 403, {
        error: "endpoint disabled on stateless public explorer gateway",
        gateway_role: "stateless-explorer",
      });
    }
    const started = Date.now();
    try {
      const upstreamRes = await fetch(`${cfg.baseUrl}${targetPathAndQuery}`, {
        method: "GET",
        signal: AbortSignal.timeout(timeoutMs),
      });
      const latency = Date.now() - started;
      const bodyBuf = Buffer.from(await upstreamRes.arrayBuffer());
      const contentType = upstreamRes.headers.get("content-type") || "application/octet-stream";

      if (
        upstreamRes.ok &&
        contentType.includes("application/json") &&
        (urlObj.pathname === "/api/v1/state/digest" || urlObj.pathname === "/api/v1/info")
      ) {
        try {
          const parsed = JSON.parse(bodyBuf.toString("utf8"));
          const h = urlObj.pathname === "/api/v1/state/digest" ? parsed?.height : parsed?.tip?.height;
          if (Number(h ?? 0) === 0) {
            return sendJson(
              res,
              503,
              {
                status: "unsynchronized",
                gateway_role: "stateless-explorer",
                upstream: cfg.id,
                region: cfg.region,
                checked_at: new Date().toISOString(),
                latency_ms: latency,
                error: "upstream reported height=0 (unsynchronized); refusing to serve as healthy",
              },
              { "X-Meridian-Upstream": cfg.id }
            );
          }
        } catch {
          // fall through
        }
      }

      res.writeHead(upstreamRes.status, {
        "Content-Type": contentType,
        "Cache-Control": "no-store",
        "X-Meridian-Gateway-Role": "stateless-explorer",
        "X-Meridian-Upstream": cfg.id,
        "X-Meridian-Upstream-Region": cfg.region,
        "X-Meridian-Upstream-Latency-Ms": String(latency),
      });
      res.end(bodyBuf);
    } catch (err) {
      return sendJson(
        res,
        503,
        {
          status: "unavailable",
          gateway_role: "stateless-explorer",
          upstream: cfg.id,
          region: cfg.region,
          checked_at: new Date().toISOString(),
          error: err instanceof Error ? err.message : String(err),
        },
        { "X-Meridian-Upstream": cfg.id }
      );
    }
  }

  async function proxyExplorerRead(req, res, targetPathAndQuery) {
    const { body } = await buildClusterStatus();
    const candidates = Object.keys(upstreams).filter((k) => body.upstreams[k]?.status === "ok");
    if (candidates.length === 0) {
      return sendJson(res, 503, {
        status: "unavailable",
        gateway_role: "stateless-explorer",
        error: "no synchronized authoritative seed node is currently reachable",
        checked_at: body.checked_at,
        upstreams: body.upstreams,
      });
    }
    return proxyToSeed(req, res, candidates[0], targetPathAndQuery);
  }

  return http.createServer(async (req, res) => {
    const method = req.method || "GET";
    if (method !== "GET" && method !== "HEAD") {
      return sendJson(res, 405, {
        error: "stateless public explorer gateway accepts read-only GET/HEAD requests only",
        gateway_role: "stateless-explorer",
      });
    }

    const reqUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = reqUrl.pathname;
    const pathAndQuery = `${pathname}${reqUrl.search}`;

    if (pathname === "/api/v1/gateway/status" || pathname === "/api/v1/state/digest") {
      const { httpStatus, body } = await buildClusterStatus();
      return sendJson(res, httpStatus, body);
    }

    const seedMatch = pathname.match(/^\/seeds\/([a-z0-9_-]+)(\/.*)$/);
    if (seedMatch) {
      const [, seedKey, subPath] = seedMatch;
      return proxyToSeed(req, res, seedKey, `${subPath}${reqUrl.search}`);
    }

    if (isAllowedExplorerReadPath(pathname)) {
      return proxyExplorerRead(req, res, pathAndQuery);
    }

    return sendJson(res, 404, {
      error: "not found",
      gateway_role: "stateless-explorer",
      endpoints: [
        "/",
        "/api/v1/gateway/status",
        "/api/v1/state/digest",
        "/seeds/nyc3/api/v1/state/digest",
        "/seeds/sfo2/api/v1/state/digest",
      ],
    });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = createGatewayServer(DEFAULT_UPSTREAMS);
  server.listen(DEFAULT_PORT, "0.0.0.0", () => {
    console.log(
      JSON.stringify({
        event: "gateway_started",
        port: DEFAULT_PORT,
        gateway_role: "stateless-explorer",
        upstreams: Object.values(DEFAULT_UPSTREAMS).map((u) => ({
          id: u.id,
          region: u.region,
          baseUrl: u.baseUrl,
        })),
      })
    );
  });
}
