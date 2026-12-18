#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeLog } from '../src/analyze.js';

export function parseArgs(argv) {
  const options = { json: false, includeClients: false, minHits: 1, topN: 8, rulesPath: null, input: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--json') options.json = true;
    else if (arg === '--include-clients') options.includeClients = true;
    else if (arg === '--min-hits' || arg === '--top' || arg === '--rules') {
      if (i + 1 >= argv.length) throw new RangeError(arg + ' requires a value');
      const value = argv[i + 1];
      i += 1;
      if (arg === '--min-hits') options.minHits = Number(value);
      else if (arg === '--top') options.topN = Number(value);
      else options.rulesPath = value;
    } else if (arg.startsWith('--')) {
      throw new RangeError('Unknown option: ' + arg);
    } else if (options.input === null) {
      options.input = arg;
    } else {
      throw new RangeError('Unexpected argument: ' + arg);
    }
  }
  return options;
}

export function formatReport(result, options) {
  const lines = [];
  const s = result.summary;
  lines.push('DNS Privacy Lens');
  lines.push('Queries: ' + s.totalQueries + ' | Unique domains: ' + s.uniqueDomains + ' | Tracker queries: ' + s.trackedQueries + ' (' + (s.trackedShare * 100).toFixed(1) + '%)');
  lines.push('Exposure score: ' + s.exposureScore + '/100 | Tracker domains: ' + s.trackerDomains + ' | Parse errors: ' + s.errorLines + ' | Skipped lines: ' + s.skippedLines);
  lines.push('Categories: ' + Object.entries(result.categories).map(([name, row]) => name + '=' + row.queries).join(', '));
  lines.push('Top domains:');
  for (const row of result.topDomains) lines.push('  ' + String(row.hits).padStart(4) + '  ' + row.domain + (row.tracked ? ' [' + row.category + ']' : ''));
  if (options.includeClients && result.clients) {
    lines.push('Clients (hashed):');
    for (const client of result.clients) lines.push('  ' + client.clientHash + '  queries=' + client.queries + ' tracker=' + client.trackerQueries + ' exposure=' + client.exposureScore);
  }
  return lines.join('\n');
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  let raw;
  if (options.input && options.input !== '-') raw = readFileSync(path.resolve(options.input), 'utf8');
  else if (!process.stdin.isTTY) raw = readFileSync(0, 'utf8');
  else throw new RangeError('input log file is required (or pipe a log on stdin)');
  const customRules = options.rulesPath ? JSON.parse(readFileSync(path.resolve(options.rulesPath), 'utf8')) : [];
  const result = analyzeLog(raw, {
    includeClients: options.includeClients,
    minHits: options.minHits,
    topN: options.topN,
    rules: customRules
  });
  process.stdout.write((options.json ? JSON.stringify(result, null, 2) : formatReport(result, options)) + '\n');
}

const invokedDirectly = Boolean(process.argv[1]) && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  try { main(); } catch (error) { process.stderr.write('error: ' + error.message + '\n'); process.exitCode = 1; }
}