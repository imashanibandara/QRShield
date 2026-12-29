"""
Helper script to build evaluation/dataset.csv from REAL public feeds + your own
collected benign URL list.

Safety & compliance guarantees:
- NEVER opens, fetches, or visits any individual URL in the dataset.
- Only downloads feed FILES (e.g. OpenPhish Community feed.txt or a local
  PhishTank online-valid.csv you downloaded with your free app key).
- Deduplicates URLs (case-insensitive, stripped trailing slash/fragment).
- Assigns a balanced, deterministic 50/50 'tuning' / 'test' split per (category, label).
- Refuses to invent URLs or labels.

Before using feeds, verify current terms:
- OpenPhish Community Feed: NON-COMMERCIAL / academic research only.
  https://openphish.com/terms.html
- PhishTank online-valid.csv: free app key recommended + descriptive User-Agent header.
  https://phishtank.net/developer_info.php
"""

from __future__ import annotations

import argparse
import csv
import random
import urllib.request
from collections import defaultdict
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_OUTPUT = SCRIPT_DIR / "dataset.csv"
FIELDNAMES = ["url", "category", "label", "source", "date_collected", "split"]


def canonicalize_url(raw: str) -> str:
    """Normalize strictly for duplicate detection (zero network calls)."""
    cleaned = raw.strip()
    try:
        parts = urlsplit(cleaned)
        return urlunsplit((
            parts.scheme.lower(),
            parts.netloc.lower(),
            parts.path.rstrip("/"),
            parts.query,
            "",  # drop fragment
        ))
    except ValueError:
        return cleaned.lower().rstrip("/")


def load_lines_file(path: Path, category: str, label: str, source: str, today: str) -> list[dict]:
    """Read a plain-text file containing one URL per line (lines starting with # ignored)."""
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        val = line.strip()
        if not val or val.startswith("#"):
            continue
        rows.append({
            "url": val,
            "category": category,
            "label": label,
            "source": source,
            "date_collected": today,
        })
    return rows


def fetch_openphish_feed(limit: int, today: str) -> list[dict]:
    """Download the OpenPhish Community feed.txt (non-commercial academic research only)."""
    req = urllib.request.Request(
        "https://openphish.com/feed.txt",
        headers={"User-Agent": "QRShield-University-Research/1.0"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        text = resp.read().decode("utf-8", errors="ignore")
    urls = [line.strip() for line in text.splitlines() if line.strip().startswith(("http://", "https://"))]
    return [
        {
            "url": u,
            "category": "phishing",
            "label": "malicious",
            "source": "openphish_community_feed",
            "date_collected": today,
        }
        for u in urls[:limit]
    ]


def load_phishtank_csv(csv_path: Path, limit: int, today: str) -> list[dict]:
    """Read a locally downloaded PhishTank online-valid.csv file (never visits URLs)."""
    rows: list[dict] = []
    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        for item in reader:
            url = (item.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            # Prefer verified online phishing entries when columns exist
            verified = (item.get("verified") or "yes").strip().lower()
            if verified not in {"yes", "true", "1"}:
                continue
            rows.append({
                "url": url,
                "category": "phishing",
                "label": "malicious",
                "source": "phishtank_online_valid_csv",
                "date_collected": today,
            })
            if len(rows) >= limit:
                break
    return rows


def deduplicate(rows: list[dict]) -> list[dict]:
    seen: set[str] = set()
    unique: list[dict] = []
    for row in rows:
        key = canonicalize_url(row["url"])
        if not key or key in seen:
            continue
        seen.add(key)
        unique.append(row)
    return unique


def _extract_domain(raw_url: str) -> str:
    """Extract lowercase hostname for domain-grouped splitting (zero network calls)."""
    try:
        host = (urlsplit(raw_url.strip()).hostname or "").lower().rstrip(".")
        return host.removeprefix("www.") or raw_url.strip().lower()
    except ValueError:
        return raw_url.strip().lower()


def assign_balanced_splits(rows: list[dict], seed: int = 42) -> list[dict]:
    """
    Assign deterministic 50/50 'tuning' / 'test' split balanced by (category, label)
    AND grouped by domain so the same domain NEVER appears in both sets.
    """
    # Group rows by (category, label) -> domain -> list[row]
    buckets: dict[tuple[str, str], dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        buckets[(row["category"], row["label"])][_extract_domain(row["url"])].append(row)

    rng = random.Random(seed)
    domain_assignment: dict[str, str] = {}
    assigned: list[dict] = []

    for key in sorted(buckets.keys()):
        dom_map = buckets[key]
        domains = list(dom_map.keys())
        rng.shuffle(domains)

        # Keep existing split if a domain was already placed in another category
        tuning_count = 0
        test_count = 0
        for dom in domains:
            dom_rows = dom_map[dom]
            if dom in domain_assignment:
                split_name = domain_assignment[dom]
            elif tuning_count <= test_count:
                split_name = "tuning"
            else:
                split_name = "test"
            domain_assignment[dom] = split_name

            if split_name == "tuning":
                tuning_count += len(dom_rows)
            else:
                test_count += len(dom_rows)

            for r in dom_rows:
                out = dict(r)
                out["split"] = split_name
                assigned.append(out)

    return assigned


def main() -> int:
    parser = argparse.ArgumentParser(description="Build evaluation/dataset.csv safely from real sources.")
    parser.add_argument("--benign-file", type=Path, help="Text file of real benign URLs (one per line)")
    parser.add_argument("--benign-category", default="genuine_university_or_login")
    parser.add_argument("--benign-source", default="manual_official_website")
    parser.add_argument("--fetch-openphish", action="store_true", help="Fetch OpenPhish community feed.txt")
    parser.add_argument("--phishtank-csv", type=Path, help="Path to downloaded PhishTank online-valid.csv")
    parser.add_argument("--malicious-limit", type=int, default=150)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    today = date.today().isoformat()
    collected: list[dict] = []

    if args.benign_file:
        collected.extend(load_lines_file(args.benign_file, args.benign_category, "benign", args.benign_source, today))
    if args.fetch_openphish:
        print("Fetching OpenPhish Community Feed (academic/non-commercial use only)...")
        collected.extend(fetch_openphish_feed(args.malicious_limit, today))
    if args.phishtank_csv:
        collected.extend(load_phishtank_csv(args.phishtank_csv, args.malicious_limit, today))

    if not collected:
        print(
            "No input sources provided.\n"
            "Provide --benign-file and/or --fetch-openphish or --phishtank-csv.\n"
            "See evaluation/README.md for exact collection steps."
        )
        return 0

    unique_rows = deduplicate(collected)
    final_rows = assign_balanced_splits(unique_rows, seed=args.seed)

    with args.output.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(final_rows)

    benign_n = sum(1 for r in final_rows if r["label"] == "benign")
    mal_n = sum(1 for r in final_rows if r["label"] == "malicious")
    tune_n = sum(1 for r in final_rows if r["split"] == "tuning")
    test_n = sum(1 for r in final_rows if r["split"] == "test")
    tune_domains = {_extract_domain(r["url"]) for r in final_rows if r["split"] == "tuning"}
    test_domains = {_extract_domain(r["url"]) for r in final_rows if r["split"] == "test"}
    overlap = len(tune_domains & test_domains)
    print(f"Wrote {len(final_rows)} unique rows to {args.output}")
    print(f"Labels: benign={benign_n}, malicious={mal_n}")
    print(f"Splits: tuning={tune_n}, test={test_n}")
    print(f"Domain overlap between tuning and test: {overlap}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
