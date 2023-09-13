# DNS Privacy Lens - Local Tracker Exposure Analyzer

> Home-lab owners and privacy-minded households have DNS query logs but no quick way to see how much of their browsing is feeding advertising, analytics, social, and telemetry endpoints. This zero-dependency Node 20 CLI parses dnsmasq, Pi-hole, and JSONL logs locally, classifies domains with longest-suffix rules, and reports a weighted exposure score, category mix, and top domains. Client attribution is optional and always SHA-256 hashed with a local salt so raw device addresses never appear in reports.

**Stack:** Web Dev - Node.js

**Status:** v0.11.0 development checkpoint (2023-09-13)

## Recent checkpoints
- v0.6.0 (2020-11-05): tighten dns lens count domains and build basic top-domain analysis implementation notes in DEVLOG
- v0.7.0 (2020-11-06): dns lens count domains and build basic top-domain analysis
- v0.8.0 (2020-11-11): refine dns lens add first CLI reading a log file and printing summary implementation notes in DEVLOG
- v0.9.0 (2021-02-12): dns lens add first CLI reading a log file and printing summary
- v0.10.0 (2023-09-06): dns lens normalize clients and parse JSONL and CRLF log input
- v0.11.0 (2023-09-13): record dns lens validate custom rules and resolve overlaps by longest suffix implementation notes in DEVLOG

## Next milestone
- v0.12.0: dns lens validate custom rules and resolve overlaps by longest suffix
