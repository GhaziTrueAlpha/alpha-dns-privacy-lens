import { createHash } from 'node:crypto';
import { compileRules, classify, CATEGORY_WEIGHTS, normalizeDomain } from './rules.js';
import { parseLog } from './parser.js';

export function hashClient(client, salt = 'dnslens-local') {
  return createHash('sha256').update(String(salt) + ':' + String(client)).digest('hex').slice(0, 12);
}

export function analyzeLog(text, options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) throw new TypeError('options must be an object');
  const parsed = parseLog(text, options);
  const rules = compileRules(options.rules || []);
  const topN = options.topN === undefined ? 8 : options.topN;
  const minHits = options.minHits === undefined ? 1 : options.minHits;
  const includeClients = options.includeClients === true;
  const clientSalt = typeof options.clientSalt === 'string' && options.clientSalt ? options.clientSalt : 'dnslens-local';
  if (!Number.isInteger(topN) || topN < 1 || topN > 100) throw new RangeError('topN must be an integer from 1 to 100');
  if (!Number.isInteger(minHits) || minHits < 1 || minHits > 100000) throw new RangeError('minHits must be an integer from 1 to 100000');
  const counts = new Map();
  const categoryCounts = { advertising: 0, analytics: 0, social: 0, telemetry: 0 };
  const clientMap = new Map();
  let totalQueries = 0;
  let trackedQueries = 0;
  let weightedExposure = 0;
  let recordsSkipped = 0;
  for (const record of parsed.records) {
    const domain = normalizeDomain(record.domain);
    if (!domain) { recordsSkipped += 1; continue; }
    totalQueries += 1;
    counts.set(domain, (counts.get(domain) || 0) + 1);
    const rule = classify(domain, rules);
    const weight = rule ? CATEGORY_WEIGHTS[rule.category] : 0;
    if (rule) {
      trackedQueries += 1;
      categoryCounts[rule.category] += 1;
      weightedExposure += weight;
    }
    if (includeClients) {
      const hash = hashClient(record.client, clientSalt);
      const client = clientMap.get(hash) || { clientHash: hash, queries: 0, trackerQueries: 0, weighted: 0 };
      client.queries += 1;
      if (rule) {
        client.trackerQueries += 1;
        client.weighted += weight;
      }
      clientMap.set(hash, client);
    }
  }
  const domainRows = [...counts.entries()].map(([domain, hits]) => {
    const rule = classify(domain, rules);
    return { domain, hits, tracked: Boolean(rule), category: rule ? rule.category : null };
  }).sort((a, b) => b.hits - a.hits || a.domain.localeCompare(b.domain));
  const maxWeighted = totalQueries * 3;
  const categories = Object.fromEntries(Object.keys(CATEGORY_WEIGHTS).map((name) => [name, {
    queries: categoryCounts[name],
    shareOfTracked: trackedQueries === 0 ? 0 : Number((categoryCounts[name] / trackedQueries).toFixed(4)),
    weight: CATEGORY_WEIGHTS[name]
  }]));
  let clients = null;
  if (includeClients) {
    clients = [...clientMap.values()]
      .map((c) => ({
        clientHash: c.clientHash,
        queries: c.queries,
        trackerQueries: c.trackerQueries,
        exposureScore: c.queries === 0 ? 0 : Math.round((c.weighted / (c.queries * 3)) * 100)
      }))
      .sort((a, b) => b.trackerQueries - a.trackerQueries || b.queries - a.queries || a.clientHash.localeCompare(b.clientHash))
      .slice(0, topN);
  }
  return {
    summary: {
      totalQueries,
      uniqueDomains: counts.size,
      trackedQueries,
      trackerDomains: domainRows.filter((row) => row.tracked).length,
      trackedShare: totalQueries === 0 ? 0 : Number((trackedQueries / totalQueries).toFixed(4)),
      weightedTrackerShare: maxWeighted === 0 ? 0 : Number((weightedExposure / maxWeighted).toFixed(4)),
      exposureScore: maxWeighted === 0 ? 0 : Math.min(100, Math.round((weightedExposure / maxWeighted) * 100)),
      parsedLines: parsed.stats.lines,
      skippedLines: parsed.stats.skipped,
      errorLines: parsed.stats.errors,
      recordsSkipped
    },
    categories,
    topDomains: domainRows.filter((row) => row.hits >= minHits).slice(0, topN),
    clients
  };
}