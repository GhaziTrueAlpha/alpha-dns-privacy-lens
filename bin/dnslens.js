#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeLog } from '../src/analyze.js';

function main() {
  const input = process.argv[2] || path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'samples', 'pihole.log');
  const result = analyzeLog(readFileSync(path.resolve(input), 'utf8'));
  process.stdout.write('Queries: ' + result.summary.totalQueries + ' | Unique domains: ' + result.summary.uniqueDomains + '\n');
  for (const row of result.topDomains) process.stdout.write('  ' + row.hits + '  ' + row.domain + '\n');
}

try { main(); } catch (error) { process.stderr.write('error: ' + error.message + '\n'); process.exitCode = 1; }