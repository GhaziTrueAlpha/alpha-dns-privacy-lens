# DNS Privacy Lens - Local Tracker Exposure Analyzer

> Home-lab owners and privacy-minded households have DNS query logs but no quick way to see how much of their browsing is feeding advertising, analytics, social, and telemetry endpoints. This zero-dependency Node 20 CLI parses dnsmasq, Pi-hole, and JSONL logs locally, classifies domains with longest-suffix rules, and reports a weighted exposure score, category mix, and top domains. Client attribution is optional and always SHA-256 hashed with a local salt so raw device addresses never appear in reports.

**Stack:** Web Dev - Node.js

**Status:** v0.21.0 development checkpoint (2026-11-20)

## Recent checkpoints
- v0.16.0 (2026-09-06): dns lens add salted client hash attribution min-hit filtering and option bounds
- v0.17.0 (2026-09-11): summarize dns lens add node tests for rules parsing exposure scoring and hashed clients implementation...
- v0.18.0 (2026-09-19): document dns lens add node tests for rules parsing exposure scoring and hashed clients implementation...
- v0.19.0 (2026-10-08): dns lens add node tests for rules parsing exposure scoring and hashed clients
- v0.20.0 (2026-11-09): dns lens harden parser line limits IPv6 brackets and rule suffix validation
- v0.21.0 (2026-11-20): refine dns lens finalize CLI flags JSON output stdin support and command tests implementation notes in DEVLOG

## Next milestone
- v1.0.0: dns lens finalize CLI flags JSON output stdin support and command tests
