# DNS Privacy Lens - Local Tracker Exposure Analyzer

Home-lab owners and privacy-minded households have DNS query logs but no quick way to see how much of their browsing is feeding advertising, analytics, social, and telemetry endpoints. This zero-dependency Node 20 CLI parses dnsmasq, Pi-hole, and JSONL logs locally, classifies domains with longest-suffix rules, and reports a weighted exposure score, category mix, and top domains. Client attribution is optional and always SHA-256 hashed with a local salt so raw device addresses never appear in reports.

**Stack:** Web Dev - Node.js  
**Edition:** Public  
**Maintainer:** Alpha Insiders

## Features
- Parses dnsmasq query lines, Pi-hole logs, and JSONL events with error samples
- Longest-suffix tracker rules with custom JSON rule overrides and four weighted categories
- Weighted exposure score, category breakdown, min-hit filtering, and top-domain ranking
- Optional salted client hashing plus JSON or readable terminal report modes

## Quick start
```bash
Run "npm test" for the node:test suite or "node bin/dnslens.js samples/pihole.log" for a report. Use "--json", "--include-clients", "--min-hits 2", "--top 5", "--rules custom-rules.json", or "-" to read a log from stdin.
```

## Project layout
- `CHANGELOG.md`
- `LICENSE`
- `README.md`
- `VERSION`
- `bin/dnslens.js`
- `docs/DEVLOG.md`
- `package.json`
- `samples/pihole.log`
- `src/analyze.js`
- `src/parser.js`
- `src/rules.js`
- `test/dnslens.test.js`

## Versioning
This repository follows a versioned commit timeline: each commit in the history records a concrete milestone, starting from 0.1.0 up to v1.0.0. See `CHANGELOG.md` for the full release timeline.

## License
MIT © 2026 Alpha Insiders
