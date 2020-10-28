import { normalizeDomain } from './rules.js';

const DNSMASQ_QUERY = /^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+dnsmasq(?:\[\d+\])?:\s+query\[([A-Za-z0-9]+)\]\s+(\S+)\s+from\s+(\S+)/i;
const DNSMASQ_OTHER = /\sdnsmasq(?:\[\d+\])?:\s+/i;

export function parseLogLine(line) {
  if (typeof line !== 'string') return { error: 'invalid-line' };
  const text = line.trim();
  if (!text || text.startsWith('#')) return { skip: true };
  const match = DNSMASQ_QUERY.exec(text);
  if (match) {
    const domain = normalizeDomain(match[2]);
    if (!domain) return { error: 'invalid-domain' };
    return { record: { domain, client: match[3], type: match[1].toUpperCase(), format: 'dnsmasq' } };
  }
  if (DNSMASQ_OTHER.test(text)) return { skip: true };
  return { error: 'unrecognized-line' };
}

export function parseLog(text) {
  if (typeof text !== 'string') throw new TypeError('log text must be a string');
  const lines = text.split('\n');
  const records = [];
  const errorSamples = [];
  const stats = { lines: 0, parsed: 0, skipped: 0, errors: 0, errorSamples };
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i] === '' && i === lines.length - 1) continue;
    stats.lines += 1;
    const outcome = parseLogLine(lines[i]);
    if (outcome.record) {
      records.push(outcome.record);
      stats.parsed += 1;
    } else if (outcome.skip) {
      stats.skipped += 1;
    } else {
      stats.errors += 1;
      if (errorSamples.length < 5) errorSamples.push({ line: i + 1, reason: outcome.error });
    }
  }
  return { records, stats };
}