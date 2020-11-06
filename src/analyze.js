import { parseLog } from './parser.js';

export function analyzeLog(text, options = {}) {
  const parsed = parseLog(text);
  const counts = new Map();
  for (const record of parsed.records) counts.set(record.domain, (counts.get(record.domain) || 0) + 1);
  const topN = Number.isInteger(options.topN) && options.topN > 0 ? options.topN : 8;
  const topDomains = [...counts.entries()]
    .map(([domain, hits]) => ({ domain, hits }))
    .sort((a, b) => b.hits - a.hits || a.domain.localeCompare(b.domain))
    .slice(0, topN);
  return {
    summary: {
      totalQueries: parsed.records.length,
      uniqueDomains: counts.size,
      parsedLines: parsed.stats.lines,
      skippedLines: parsed.stats.skipped,
      errorLines: parsed.stats.errors
    },
    topDomains
  };
}