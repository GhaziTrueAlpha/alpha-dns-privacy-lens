import { normalizeDomain } from './rules.js';

const DNSMASQ_QUERY = /^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+dnsmasq(?:\[\d+\])?:\s+query\[([A-Za-z0-9]+)\]\s+(\S+)\s+from\s+(\S+)/i;
const DNSMASQ_OTHER = /\sdnsmasq(?:\[\d+\])?:\s+/i;
const IPV4_WITH_PORT = /^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/;

export function normalizeClient(raw) {
  if (typeof raw !== 'string') return 'unknown';
  let value = raw.trim();
  if (!value) return 'unknown';
  if (value.startsWith('[')) {
    const end = value.indexOf(']');
    if (end > 1) value = value.slice(1, end);
  }
  value = value.replace(/#\d+$/, '');
  const v4 = IPV4_WITH_PORT.exec(value);
  if (v4) value = v4[1];
  return value.slice(0, 64);
}

function parseJsonLine(line) {
  let obj;
  try { obj = JSON.parse(line); } catch (e) { return { error: 'invalid-json' }; }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return { error: 'invalid-json-object' };
  const domain = normalizeDomain(obj.domain ?? obj.qname ?? obj.host);
  if (!domain) return { error: 'invalid-domain' };
  const client = normalizeClient(obj.client ?? obj.src_ip ?? obj.src);
  const type = typeof obj.type === 'string' ? obj.type.toUpperCase().slice(0, 12) : 'A';
  return { record: { domain, client, type, format: 'jsonl' } };
}

export function parseLogLine(line) {
  if (typeof line !== 'string') return { error: 'invalid-line' };
  const text = line.trim();
  if (!text || text.startsWith('#')) return { skip: true };
  if (text.startsWith('{')) return parseJsonLine(text);
  const match = DNSMASQ_QUERY.exec(text);
  if (match) {
    const domain = normalizeDomain(match[2]);
    if (!domain) return { error: 'invalid-domain' };
    return { record: { domain, client: normalizeClient(match[3]), type: match[1].toUpperCase(), format: 'dnsmasq' } };
  }
  if (DNSMASQ_OTHER.test(text)) return { skip: true };
  return { error: 'unrecognized-line' };
}

export function parseLog(text, options = {}) {
  if (typeof text !== 'string') throw new TypeError('log text must be a string');
  const maxLineLength = Number.isInteger(options.maxLineLength) && options.maxLineLength > 0 ? options.maxLineLength : 4096;
  const lines = text.split(/\r?\n/);
  const records = [];
  const errorSamples = [];
  const stats = { lines: 0, parsed: 0, skipped: 0, errors: 0, errorSamples };
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i] === '' && i === lines.length - 1) continue;
    stats.lines += 1;
    const outcome = lines[i].length > maxLineLength ? { error: 'line-too-long' } : parseLogLine(lines[i]);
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