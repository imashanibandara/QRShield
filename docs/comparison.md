# Comparison: QRShield vs. Established Threat-Intelligence Platforms

> **Verification note:** Claims below for Google Safe Browsing, VirusTotal, and URLScan.io were verified against their official developer documentation (`developers.google.com/safe-browsing`, `docs.virustotal.com`, `urlscan.io/docs/api/`).

| Dimension | QRShield (This Project) | Google Safe Browsing (API v4) | VirusTotal (API v3) | URLScan.io |
|---|---|---|---|---|
| **Primary focus** | **QR image decoding & Quishing detection** for the general public (URL, Wi-Fi, EMVCo/LANKAQR, text) | URL threat-list lookup for browsers & apps | Multi-vendor malware/URL/file scanning & threat intelligence | Live headless-browser webpage sandbox & forensic capture |
| **Native QR image upload & OpenCV decoding** | **Yes** (single & multi-QR, blur/contrast preprocessing) | No (URLs/hashes only) | No (files/URLs/domains/IPs; no QR UX) | No (URL submission) |
| **EMVCo / LANKAQR & Wi-Fi parsing** | **Yes** (TLV + CRC-16 check, masked Wi-Fi password) | No | No | No |
| **Visits / executes the submitted URL?** | **No** — 100% static string/structure analysis | No (checks threat lists via `threatMatches:find`) | Asynchronously scans submitted URLs across engines | **Yes** — loads URL in a headless browser, executes JS, logs network requests |
| **Rendered screenshot & DOM snapshot** | No | No | No | **Yes** (`/screenshots/{id}.png` & `/dom/{id}/`) |
| **Threat coverage / intelligence scale** | **Small**: static heuristic rules + local admin-approved `verified_threats` | **Very large**: Google's continuously updated global lists (`MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`, `POTENTIALLY_HARMFUL_APPLICATION`) | **Very large**: aggregated verdicts from dozens of antivirus/security vendor engines | **Large**: behavioral verdicts, network graph, brand impersonation, community scans |
| **Explainability for non-technical users** | **High**: plain-language rule reasons, risk meter, tailored safety steps | Low (binary/category threat match only) | Medium (vendor detection counts, more technical) | Medium–High (visual screenshot, but forensic UI is security-analyst focused) |
| **Community reporting with admin review** | **Yes** (`reports` → admin approve/reject → `verified_threats`) | Report via separate Safe Browsing web form | Community comments/votes; files shared back to ecosystem | Public/unlisted/private scan visibility |
| **Public API pricing & rate limits** | Self-hosted, configurable local rate limit | Free **for non-commercial use only**; default quota in Developer Console (commercial use requires Cloud Web Risk API) | Public API **non-commercial only**: **4 req/min**, **500 req/day** (`HTTP 429` when exceeded) | Fixed-window per-minute/hour/day quotas with `X-Rate-Limit-*` headers and `GET /api/v1/quotas` (`HTTP 429` when exceeded) |

---

## Where Established Platforms Are Stronger Than QRShield (Honest Assessment)

1. **Global real-time threat coverage:** Google Safe Browsing and VirusTotal maintain massive, continuously updated global threat databases and multi-vendor consensus. QRShield relies strictly on static heuristics plus its small admin-approved local database, so it **will miss** clean-looking phishing URLs hosted on legitimate compromised sites (`false negatives`).
2. **Dynamic behavioral analysis:** URLScan.io actually opens suspicious pages inside an isolated headless browser, capturing redirects, JavaScript execution, contacted IPs, DOM snapshots, and screenshots. QRShield intentionally performs **no network fetches** for safety and simplicity, so it cannot follow URL shorteners, detect redirect chains, or see what a page actually looks like.
3. **False positives on unusual legitimate URLs:** Static heuristics (e.g., long URLs, query keywords like `login`/`verify`) can occasionally flag genuine sites as `Medium` risk. Established reputation databases have far lower false-positive rates on known popular domains.
4. **No recipient verification:** QRShield checks EMVCo/LANKAQR structure and CRC-16 integrity, **not** whether a merchant belongs to the real business in front of the user.

## Where QRShield Complements Them
- Purpose-built **QR-first workflow** for ordinary citizens (drag-and-drop, mobile camera capture, multi-QR warning).
- Safe static inspection of **non-URL QR types** (`Wi-Fi`, `EMVCo/LANKAQR`, disguised `text`).
- Transparent, student-auditable **rule IDs + plain-language advice** designed for public education.
- Optional **Phase 8** integration lets QRShield query Google Safe Browsing / VirusTotal as an extra signal while remaining fully functional offline without them.

---

## Official Documentation References
- Google Safe Browsing API v4 Usage Limits & Overview: https://developers.google.com/safe-browsing/v4/usage-limits and https://developers.google.com/safe-browsing/v4/lookup-api
- VirusTotal API v3 Public vs. Premium Limits & URL Endpoints: https://docs.virustotal.com/reference/public-vs-premium-api and https://docs.virustotal.com/reference/scan-url
- URLScan.io Official API & Rate Limits: https://urlscan.io/docs/api/
