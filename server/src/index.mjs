import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_STRATEGIES_PATH = path.resolve(__dirname, '../../catalogs/strategies.json');

/**
 * Loads the canonical allowlist of strategy IDs from catalogs/strategies.json
 * to prevent data poisoning via arbitrary or fake strategy names (Section 10).
 */
export function loadAllowedStrategyIds(strategiesPath = DEFAULT_STRATEGIES_PATH) {
  const raw = JSON.parse(fs.readFileSync(strategiesPath, 'utf8'));
  return new Set((raw.strategies || []).map((s) => s.id));
}

/**
 * Privacy-preserving in-memory + optional JSON-persisted aggregator (Section 10).
 * Client IPs are NEVER stored or logged; ephemeral per-window rate-limit tokens
 * use a rotated random secret and are discarded every 5 minutes.
 */
export class StatsStore {
  constructor({ allowedStrategies, minConfirmations = 3, maxReportsPerWindow = 30 } = {}) {
    this.allowedStrategies = allowedStrategies || loadAllowedStrategyIds();
    this.minConfirmations = minConfirmations;
    this.maxReportsPerWindow = maxReportsPerWindow;
    /** @type {Map<string, { ok: number, fail: number, reporters: Set<string>, lastUpdated: number }>} */
    this.buckets = new Map();
    /** @type {Map<string, { count: number, resetAt: number }>} */
    this.rateLimits = new Map();
    this.ephemeralSalt = crypto.randomBytes(32);
    this.saltRotatedAt = Date.now();
  }

  _ephemeralReporterHash(remoteAddr) {
    const now = Date.now();
    if (now - this.saltRotatedAt > 5 * 60 * 1000) {
      this.ephemeralSalt = crypto.randomBytes(32);
      this.saltRotatedAt = now;
      this.rateLimits.clear();
    }
    return crypto
      .createHmac('sha256', this.ephemeralSalt)
      .update(String(remoteAddr || 'anon'))
      .digest('hex')
      .slice(0, 16);
  }

  checkRateLimit(remoteAddr) {
    const token = this._ephemeralReporterHash(remoteAddr);
    const now = Date.now();
    const rec = this.rateLimits.get(token);
    if (!rec || rec.resetAt < now) {
      this.rateLimits.set(token, { count: 1, resetAt: now + 60_000 });
      return { allowed: true, token };
    }
    if (rec.count >= this.maxReportsPerWindow) {
      return { allowed: false, token };
    }
    rec.count += 1;
    return { allowed: true, token };
  }

  recordReport(body, reporterToken) {
    if (!body || typeof body !== 'object') {
      return { ok: false, error: 'INVALID_JSON' };
    }
    const { asn, region, serviceId, strategyId, success, appVersion, catalogVersion } = body;
    if (!Number.isInteger(asn) || asn <= 0 || asn > 4_294_967_295) {
      return { ok: false, error: 'INVALID_ASN' };
    }
    if (typeof region !== 'string' || !/^[A-Z]{2}$/.test(region)) {
      return { ok: false, error: 'INVALID_REGION' };
    }
    if (typeof serviceId !== 'string' || !/^[a-z0-9-]{1,64}$/.test(serviceId)) {
      return { ok: false, error: 'INVALID_SERVICE' };
    }
    if (typeof strategyId !== 'string' || !this.allowedStrategies.has(strategyId)) {
      return { ok: false, error: 'UNKNOWN_STRATEGY' };
    }
    if (typeof success !== 'boolean') {
      return { ok: false, error: 'INVALID_SUCCESS' };
    }
    if (typeof appVersion !== 'string' || typeof catalogVersion !== 'string') {
      return { ok: false, error: 'INVALID_VERSION' };
    }

    const key = `${asn}|${serviceId}|${strategyId}`;
    let entry = this.buckets.get(key);
    if (!entry) {
      entry = { ok: 0, fail: 0, reporters: new Set(), lastUpdated: Date.now() };
      this.buckets.set(key, entry);
    }
    // Cap duplicate weight per ephemeral reporter token to mitigate poisoning
    const voteKey = `${reporterToken}:${success ? '1' : '0'}`;
    if (!entry.reporters.has(voteKey)) {
      entry.reporters.add(voteKey);
      if (success) entry.ok += 1;
      else entry.fail += 1;
      entry.lastUpdated = Date.now();
    }
    return { ok: true };
  }

  getTop(asn, serviceId) {
    const prefix = `${asn}|${serviceId}|`;
    const candidates = [];
    for (const [key, val] of this.buckets.entries()) {
      if (!key.startsWith(prefix)) continue;
      const total = val.ok + val.fail;
      if (val.ok < this.minConfirmations) continue;
      const strategyId = key.slice(prefix.length);
      candidates.push({
        strategyId,
        successRate: Number((val.ok / Math.max(1, total)).toFixed(4)),
        confirmations: val.ok,
      });
    }
    candidates.sort((a, b) => b.successRate - a.successRate || b.confirmations - a.confirmations);
    return candidates.slice(0, 10);
  }
}

export function createStatsServer(store = new StatsStore()) {
  return http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');

    if (req.method === 'GET' && url.pathname === '/v1/health') {
      res.writeHead(200);
      res.end(JSON.stringify({ status: 'ok', strategiesLoaded: store.allowedStrategies.size }));
      return;
    }

    if (req.method === 'GET' && url.pathname === '/v1/top') {
      const asn = Number(url.searchParams.get('asn'));
      const service = url.searchParams.get('service') || '';
      if (!Number.isInteger(asn) || asn <= 0 || !/^[a-z0-9-]{1,64}$/.test(service)) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: 'INVALID_QUERY' }));
        return;
      }
      res.writeHead(200);
      res.end(JSON.stringify({ asn, service, strategies: store.getTop(asn, service) }));
      return;
    }

    if (req.method === 'POST' && url.pathname === '/v1/report') {
      // Optional x-test-reporter header only when REOPEN_ALLOW_TEST_REPORTER=1 (unit tests)
      const remoteKey =
        process.env.REOPEN_ALLOW_TEST_REPORTER === '1' && req.headers['x-test-reporter']
          ? String(req.headers['x-test-reporter'])
          : req.socket.remoteAddress || 'unknown';
      const rl = store.checkRateLimit(remoteKey);
      if (!rl.allowed) {
        res.writeHead(429);
        res.end(JSON.stringify({ error: 'RATE_LIMITED' }));
        return;
      }

      let body = '';
      let tooLarge = false;
      req.on('data', (chunk) => {
        body += chunk.toString('utf8');
        if (body.length > 4096) {
          tooLarge = true;
          req.destroy();
        }
      });
      req.on('end', () => {
        if (tooLarge) {
          res.writeHead(413);
          res.end(JSON.stringify({ error: 'PAYLOAD_TOO_LARGE' }));
          return;
        }
        try {
          const parsed = JSON.parse(body);
          const result = store.recordReport(parsed, rl.token);
          if (!result.ok) {
            res.writeHead(400);
            res.end(JSON.stringify({ error: result.error }));
            return;
          }
          res.writeHead(202);
          res.end(JSON.stringify({ accepted: true }));
        } catch {
          res.writeHead(400);
          res.end(JSON.stringify({ error: 'MALFORMED_JSON' }));
        }
      });
      return;
    }

    res.writeHead(404);
    res.end(JSON.stringify({ error: 'NOT_FOUND' }));
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 8787);
  const strategiesPath = process.env.STRATEGIES_PATH || DEFAULT_STRATEGIES_PATH;
  const store = new StatsStore({ allowedStrategies: loadAllowedStrategyIds(strategiesPath) });
  const server = createStatsServer(store);
  server.listen(port, '0.0.0.0', () => {
    console.log(`Reopen anonymous stats server listening on :${port} (zero IP persistence)`);
  });
}
