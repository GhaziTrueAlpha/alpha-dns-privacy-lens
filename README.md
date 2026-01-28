# DNS Privacy Lens - Local Tracker Exposure Analyzer

> Home-lab owners and privacy-minded households have DNS query logs but no quick way to see how much of their browsing is feeding advertising, analytics, social, and telemetry endpoints. This zero-dependency Node 20 CLI parses dnsmasq, Pi-hole, and JSONL logs locally, classifies domains with longest-suffix rules, and reports a weighted exposure score, category mix, and top domains. Client attribution is optional and always SHA-256 hashed with a local salt so raw device addresses never appear in reports.

**Stack:** Web Dev - Node.js

**Status:** v0.15.0 development checkpoint (2026-01-28)

## Recent checkpoints
- v0.10.0 (2023-09-06): dns lens normalize clients and parse JSONL and CRLF log input
- v0.11.0 (2023-09-13): record dns lens validate custom rules and resolve overlaps by longest suffix implementation notes in DEVLOG
- v0.12.0 (2024-02-22): dns lens validate custom rules and resolve overlaps by longest suffix
- v0.13.0 (2026-01-06): dns lens add weighted tracker exposure score and category breakdown
- v0.14.0 (2026-01-11): outline dns lens add salted client hash attribution min-hit filtering and option bounds implementation...
- v0.15.0 (2026-01-28): record dns lens add salted client hash attribution min-hit filtering and option bounds implementation...

## Next milestone
- v0.16.0: dns lens add salted client hash attribution min-hit filtering and option bounds
