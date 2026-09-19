# DNS Privacy Lens - Local Tracker Exposure Analyzer

> Home-lab owners and privacy-minded households have DNS query logs but no quick way to see how much of their browsing is feeding advertising, analytics, social, and telemetry endpoints. This zero-dependency Node 20 CLI parses dnsmasq, Pi-hole, and JSONL logs locally, classifies domains with longest-suffix rules, and reports a weighted exposure score, category mix, and top domains. Client attribution is optional and always SHA-256 hashed with a local salt so raw device addresses never appear in reports.

**Stack:** Web Dev - Node.js

**Status:** v0.18.0 development checkpoint (2026-09-19)

## Recent checkpoints
- v0.13.0 (2026-01-06): dns lens add weighted tracker exposure score and category breakdown
- v0.14.0 (2026-01-11): outline dns lens add salted client hash attribution min-hit filtering and option bounds implementation...
- v0.15.0 (2026-01-28): record dns lens add salted client hash attribution min-hit filtering and option bounds implementation...
- v0.16.0 (2026-09-06): dns lens add salted client hash attribution min-hit filtering and option bounds
- v0.17.0 (2026-09-11): summarize dns lens add node tests for rules parsing exposure scoring and hashed clients implementation...
- v0.18.0 (2026-09-19): document dns lens add node tests for rules parsing exposure scoring and hashed clients implementation...

## Next milestone
- v0.19.0: dns lens add node tests for rules parsing exposure scoring and hashed clients
