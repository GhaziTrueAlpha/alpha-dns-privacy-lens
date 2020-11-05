# DNS Privacy Lens - Local Tracker Exposure Analyzer

> Home-lab owners and privacy-minded households have DNS query logs but no quick way to see how much of their browsing is feeding advertising, analytics, social, and telemetry endpoints. This zero-dependency Node 20 CLI parses dnsmasq, Pi-hole, and JSONL logs locally, classifies domains with longest-suffix rules, and reports a weighted exposure score, category mix, and top domains. Client attribution is optional and always SHA-256 hashed with a local salt so raw device addresses never appear in reports.

**Stack:** Web Dev - Node.js

**Status:** v0.6.0 development checkpoint (2020-11-05)

## Recent checkpoints
- v0.1.0 (2019-12-27): dns lens set up ESM package metadata and mixed Pi-hole sample log
- v0.2.0 (2020-01-03): review dns lens add built-in tracker suffix rules and category weights implementation notes in DEVLOG
- v0.3.0 (2020-07-02): dns lens add built-in tracker suffix rules and category weights
- v0.4.0 (2020-10-28): dns lens parse dnsmasq query lines into normalized records
- v0.5.0 (2020-10-31): polish dns lens count domains and build basic top-domain analysis implementation notes in DEVLOG
- v0.6.0 (2020-11-05): tighten dns lens count domains and build basic top-domain analysis implementation notes in DEVLOG

## Next milestone
- v0.7.0: dns lens count domains and build basic top-domain analysis
