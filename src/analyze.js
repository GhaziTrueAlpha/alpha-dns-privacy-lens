import { compileRules, classify, CATEGORY_WEIGHTS } from './rules.js';
import { parseLog } from './parser.js';

export function analyzeLog(text, options = {}) {
  const parsed = parseLog(text, options);
  const rules = compileRules(options.rules || []);
  const topN = Number.isInteger(options.topN) && options.topN > 0 ? options.topN : 8;
  const counts = new Map();
  const categoryCounts = { advertising: 0, analytics: 0, social: 0, telemetry: 0 };
  let totalQueries = 0;
  let trackedQueries = 0;
  let weightedExposure = 0;
  for (const record of parsed.records) {
    totalQueries += 1;
    counts.set(record.domain, (counts.get(record.domain) || 0) + 1);
    const rule = classify(record.domain, rules);
    if (rule) {
      trackedQueries += 1;
      categoryCounts[rule.category] += 1;
      weightedExposure += CATEGORY_WEIGHTS[rule.category];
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
      errorLines: parsed.stats.errors
    },
    categories,
    topDomains: domainRows.slice(0, topN),
    clients: null
  };
}