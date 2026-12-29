# Comparison: QRShield vs. Google Safe Browsing, VirusTotal, and URLScan.io

> **Verification note:** All claims below for external platforms were checked against their official documentation and public product pages (links at the bottom). We do **not** claim QRShield is uniquely capable of QR inspection or community reporting where established tools also provide them.

| Dimension | QRShield (This Project) | Google Safe Browsing (API v4) | VirusTotal (API v3) | URLScan.io |
|---|---|---|---|---|
| **Input type** | QR code images (`PNG`, `JPG`, `WebP`, `BMP`) **and** manual URL strings | URLs / URL hash prefixes | Files (including images), URLs, domains, IPs, hashes | URLs submitted for live browser rendering |
| **QR code support** | **Dedicated QR-first workflow** via OpenCV (`detectAndDecodeMulti`, blur/contrast preprocessing) + EMVCo/LANKAQR & Wi-Fi parsing | **No** (URL/hash lookups only; no image upload or QR decoding) | **Partial / indirect** — no dedicated QR-decoder API/UX, though image files can be uploaded to its file pipeline; standard practice is decoding the QR first and scanning the extracted URL | **Yes (embedded in scanned pages)** — automatically detects QR codes in webpage screenshots during scans and extracts their destination URLs to counter quishing |
| **Detection method** | **100% static** rule engine (structure, keywords, punycode, IP host, shortener, CRC-16) + local admin-approved `verified_threats` | Threat-list lookup (`MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, `POTENTIALLY_HARMFUL_APPLICATION`) backed by Google's global crawlers | Multi-vendor consensus across dozens of antivirus/security engines + URL scanning | **Dynamic headless browser sandbox** — visits URL, executes JS, logs network/IP requests, captures DOM & screenshot |
| **Explanation to users** | **High for non-technical users**: 0–100 score, Low/Medium/High icon+label, plain-language rule reasons, URL anatomy chips, actionable advice | **Low**: threat category match only (no per-rule explanation) | **Medium**: vendor detection ratios and categories (`phishing`, `malicious`, `suspicious`, `spam`), aimed at technical users | **Medium–High**: rendered screenshot, DOM, network graph, verdicts (rich forensic view aimed mainly at security analysts) |
| **Community reporting** | **Yes** — authenticated users submit reports; only **admin-approved** items enter `verified_threats` | **Yes** — separate public web form (`report_phish`) reviewed by Google systems & teams | **Yes** — registered community members post comments, `#phishing` tags, and reputation votes | **Yes** — community verdicts (`verdicts.community`), scan tags, and direct intel reporting channels |
| **Usage limits & terms** | Self-hosted; configurable local rate limits | Free **non-commercial use only**; default quota in Developer Console (commercial use requires Cloud Web Risk API) | Public API **non-commercial only**: **4 req/min**, **500 req/day** (`HTTP 429` when exceeded) | Fixed-window minute/hour/day quotas (`HTTP 429`), tracked via `X-Rate-Limit-*` headers and `GET /api/v1/quotas` |
| **Key strengths** | QR-first public UX; air-gapped static safety; parses Wi-Fi (masked) & EMVCo/LANKAQR; transparent student-auditable rules | Massive global threat database; near-instant checks; very low false-positive rate on popular sites | Huge multi-vendor consensus; deep file/URL/domain enrichment; strong community tags | Real dynamic rendering shows redirects, screenshots, JS behavior, contacted IPs, and embedded QR links |
| **Key weaknesses** | Misses clean-looking phishing on compromised HTTPS sites (false negatives); heuristics can flag unusual genuine URLs (false positives); cannot verify payment recipients or follow shorteners | No QR/Wi-Fi/payment parsing; no plain-language breakdown; non-commercial API restriction | No dedicated QR decoding UX; very tight free API quota (4 req/min); results can be technical for everyday citizens | Actually visits the URL (remote sandbox, not offline); public scans may expose sensitive URLs unless unlisted/private; forensic UI is complex for general public |

---

## Honest Assessment: Where Established Platforms Are Better Than QRShield

1. **Global threat coverage:** Google Safe Browsing and VirusTotal maintain massive, continuously updated global threat databases across millions of sites and dozens of security vendors. QRShield only has static heuristics plus a small admin-approved local database, so it **will miss** newly compromised HTTPS sites that look structurally normal.
2. **Dynamic inspection & redirects:** URLScan.io loads suspicious pages in a headless browser, follows redirects, runs JavaScript, saves DOM snapshots/screenshots, and even detects QR codes embedded inside those screenshots. QRShield performs **zero network fetches**, so it cannot inspect where a shortened link redirects or what the rendered page looks like.
3. **Lower false positives on complex legitimate sites:** Established reputation databases know popular university, banking, and SaaS login domains. QRShield's static heuristics (length, keywords like `login`/`verify`) can occasionally score legitimate pages as `Medium` risk.
4. **Mature community scale:** All three platforms benefit from global security researcher communities and automated telemetry; QRShield's community database starts empty and depends on local admin reviews.
5. **No recipient verification:** QRShield validates EMVCo/LANKAQR structure and CRC-16 checksum integrity statically — it **cannot** verify whether a merchant actually belongs to the real business in front of the user.

---

## Official Documentation Links
- **Google Safe Browsing API v4 Lookup:** https://developers.google.com/safe-browsing/v4/lookup-api
- **Google Safe Browsing Usage Limits & Non-Commercial Terms:** https://developers.google.com/safe-browsing/v4/usage-limits
- **Google Safe Browsing Phishing Report Form:** https://safebrowsing.google.com/safebrowsing/report_phish/
- **VirusTotal API v3 Public vs. Premium Limits:** https://docs.virustotal.com/reference/public-vs-premium-api
- **VirusTotal API v3 URL Scanning:** https://docs.virustotal.com/reference/scan-url
- **VirusTotal Community & Phishing Reports:** https://docs.virustotal.com/docs/join-community
- **URLScan.io Official Docs & Rate Limits:** https://docs.urlscan.io/ and https://urlscan.io/docs/api/
- **URLScan.io Automated QR Code Extraction Feature:** https://urlscan.io/blog/ (search "QR codes" in official changelog/docs)
