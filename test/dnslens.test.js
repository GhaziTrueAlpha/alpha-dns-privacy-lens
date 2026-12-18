import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeLog, hashClient } from '../src/analyze.js';
import { normalizeClient, parseLog, parseLogLine } from '../src/parser.js';
import { classify, compileRules, normalizeDomain, normalizeSuffix } from '../src/rules.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(here, '..');
const sampleLog = readFileSync(path.join(root, 'samples', 'pihole.log'), 'utf8');

test('rules classify subdomains by specific suffix and custom overrides', () => {
  const rules = compileRules([{ suffix: '.Example.COM.', category: 'advertising' }]);
  assert.equal(classify('api.example.com', rules).category, 'advertising');
  assert.equal(classify('ads.doubleclick.net', rules).suffix, 'doubleclick.net');
  assert.equal(classify('notdoubleclick.net', rules), null);
  assert.equal(normalizeDomain(' CDN.Example.ORG. '), 'cdn.example.org');
  assert.equal(normalizeDomain('bad..example.org'), null);
  assert.equal(normalizeSuffix('.tracker.example.com.'), 'tracker.example.com');
  const nested = compileRules([{ suffix: 'analytics.google.com', category: 'advertising' }]);
  assert.equal(classify('stats.analytics.google.com', nested).category, 'advertising');
  assert.equal(classify('www.google-analytics.com', nested).suffix, 'google-analytics.com');
});

test('hardened rules reject inherited categories bare suffixes and trim dot runs', () => {
  assert.throws(() => compileRules([{ suffix: 'example.com', category: 'toString' }]), /category/);
  assert.throws(() => compileRules([{ suffix: 'localhost', category: 'analytics' }]), /suffix/);
  assert.throws(() => compileRules([{ suffix: '.example.com.', category: 5 }]), /category/);
  assert.equal(normalizeSuffix('...Example.COM...'), 'example.com');
  assert.equal(compileRules([{ suffix: '.example.com.', category: 'telemetry' }]).find((r) => r.suffix === 'example.com').category, 'telemetry');
});

test('parser accepts dnsmasq queries and JSONL while skipping reply lines', () => {
  const parsed = parseLog(sampleLog);
  assert.equal(parsed.records.length, 10);
  assert.deepEqual(parsed.stats, { lines: 12, parsed: 10, skipped: 2, errors: 0, errorSamples: [] });
  assert.equal(parsed.records.find((r) => r.domain === 'cdn.example.org').client, '192.168.1.22');
  assert.equal(parsed.records.find((r) => r.format === 'jsonl').domain, 'www.hotjar.com');
  assert.equal(normalizeClient('192.168.1.20:5353'), '192.168.1.20');
  assert.equal(normalizeClient('192.168.1.20#5353'), '192.168.1.20');
  assert.equal(normalizeClient('[2001:db8::5]:5353'), '2001:db8::5');
  assert.equal(normalizeClient('2001:db8::5#5353'), '2001:db8::5');
  assert.equal(parseLogLine('Dec 20 08:00:03 dnsmasq[812]: forwarded ads.doubleclick.net to 1.1.1.1').skip, true);
  assert.equal(parseLogLine('weird line').error, 'unrecognized-line');
});

test('hardened parser records line length errors bad JSON and CRLF line numbers', () => {
  assert.equal(parseLogLine('{"client":"192.168.1.9","domain":"bad..domain"}').error, 'invalid-domain');
  assert.equal(parseLogLine('{not json').error, 'invalid-json');
  const parsed = parseLog('x'.repeat(5000) + '\nweird line\r\n', { maxLineLength: 4096 });
  assert.equal(parsed.stats.errors, 2);
  assert.equal(parsed.stats.errorSamples[0].reason, 'line-too-long');
  assert.equal(parsed.stats.errorSamples[1].line, 2);
  assert.equal(parseLog('weird line\r\n').stats.errorSamples[0].line, 1);
  assert.throws(() => parseLog(null), /log text must be a string/);
});

test('analyzer scores sample log with weighted tracker exposure', () => {
  const result = analyzeLog(sampleLog);
  assert.deepEqual(result.summary, {
    totalQueries: 10, uniqueDomains: 8, trackedQueries: 5, trackerDomains: 5,
    trackedShare: 0.5, weightedTrackerShare: 0.3167, exposureScore: 32,
    parsedLines: 12, skippedLines: 2, errorLines: 0, recordsSkipped: 0
  });
  assert.equal(result.categories.analytics.queries, 2);
  assert.equal(result.categories.analytics.shareOfTracked, 0.4);
  assert.equal(result.categories.advertising.queries, 1);
  assert.equal(result.categories.social.queries, 1);
  assert.equal(result.categories.telemetry.queries, 1);
  assert.equal(result.clients, null);
  assert.equal(result.topDomains[0].domain, 'api.example.org');
  assert.equal(result.topDomains[0].hits, 3);
  assert.equal(result.topDomains[0].tracked, false);
  assert.equal(result.topDomains.find((d) => d.domain === 'www.hotjar.com').category, 'analytics');
});

test('client attribution is salted hashed sorted and limited by minHits', () => {
  const result = analyzeLog(sampleLog, { includeClients: true, clientSalt: 'test-salt', minHits: 2, topN: 10 });
  assert.equal(result.topDomains.length, 1);
  assert.equal(result.topDomains[0].domain, 'api.example.org');
  assert.equal(result.clients.length, 4);
  const byIp = (ip) => result.clients.find((c) => c.clientHash === hashClient(ip, 'test-salt'));
  assert.equal(byIp('192.168.1.20').queries, 3);
  assert.equal(byIp('192.168.1.20').trackerQueries, 2);
  assert.equal(byIp('192.168.1.20').exposureScore, 56);
  assert.equal(byIp('192.168.1.21').trackerQueries, 2);
  assert.equal(byIp('192.168.1.21').exposureScore, 39);
  assert.equal(byIp('192.168.1.22').queries, 3);
  assert.equal(byIp('192.168.1.22').trackerQueries, 1);
  assert.equal(byIp('2001:db8::5').queries, 1);
  assert.equal(result.clients[0].trackerQueries >= result.clients[3].trackerQueries, true);
  assert.equal(JSON.stringify(result).includes('192.168.1.20'), false);
  assert.equal(hashClient('192.168.1.20', 'test-salt').length, 12);
});

test('empty input and invalid options are handled predictably', () => {
  const empty = analyzeLog('');
  assert.equal(empty.summary.totalQueries, 0);
  assert.equal(empty.summary.exposureScore, 0);
  assert.equal(empty.categories.analytics.shareOfTracked, 0);
  assert.deepEqual(empty.topDomains, []);
  assert.equal(empty.clients, null);
  assert.throws(() => analyzeLog(sampleLog, { topN: 0 }), /topN/);
  assert.throws(() => analyzeLog(sampleLog, { minHits: 1.5 }), /minHits/);
  assert.throws(() => analyzeLog(sampleLog, null), /options must be an object/);
});

test('CLI emits JSON with limits human report and clean exit codes', () => {
  const cli = path.join(root, 'bin', 'dnslens.js');
  const json = spawnSync(process.execPath, [cli, path.join(root, 'samples', 'pihole.log'), '--json', '--include-clients', '--min-hits', '2'], { encoding: 'utf8' });
  assert.equal(json.status, 0);
  const result = JSON.parse(json.stdout);
  assert.equal(result.summary.exposureScore, 32);
  assert.equal(result.topDomains.length, 1);
  assert.equal(result.clients.length, 4);
  assert.equal(json.stdout.includes('192.168.1.20'), false);
  const human = spawnSync(process.execPath, [cli, path.join(root, 'samples', 'pihole.log')], { encoding: 'utf8' });
  assert.equal(human.status, 0);
  assert.match(human.stdout, /Exposure score: 32\/100/);
  assert.match(human.stdout, /ads\.doubleclick\.net \[advertising\]/);
  const bad = spawnSync(process.execPath, [cli, path.join(root, 'samples', 'pihole.log'), '--top', '0'], { encoding: 'utf8' });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /topN/);
  const unknown = spawnSync(process.execPath, [cli, path.join(root, 'samples', 'pihole.log'), '--wat'], { encoding: 'utf8' });
  assert.equal(unknown.status, 1);
  assert.match(unknown.stderr, /Unknown option/);
});