"""
QRShield rule-engine evaluation script.

Guarantees for fair academic evaluation:
- Runs strictly with external APIs OFF and verified_threats OFF.
- Performs a deterministic stratified split into 'tuning' and 'test' sets so
  thresholds are tuned only on the tuning set, never on the final test set.
- Treats 'Medium' and 'High' risk levels as positive ('malicious').
- Reports TP, FP, FN, TN, Precision = TP/(TP+FP), Recall = TP/(TP+FN),
  category breakdown, and lists every wrong case (FP and FN).
- Refuses to invent data: prints clear guidance if dataset.csv has no rows yet.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

# Allow importing backend modules cleanly regardless of working directory
SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.rules import thresholds as cfg  # noqa: E402
from app.rules.engine import analyze_content  # noqa: E402
from app.services.content_parser import parse_qr_content  # noqa: E402

RESULTS_DIR = SCRIPT_DIR / "results"
DEFAULT_DATASET = SCRIPT_DIR / "dataset.csv"
REQUIRED_COLUMNS = {"url", "category", "label", "source", "date_collected"}
POSITIVE_LEVELS = {"Medium", "High"}


def load_dataset(csv_path: Path) -> list[dict]:
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset file not found: {csv_path}")

    with csv_path.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or not REQUIRED_COLUMNS.issubset(set(reader.fieldnames)):
            raise ValueError(
                f"CSV header must include columns: {sorted(REQUIRED_COLUMNS)}. "
                f"Found: {reader.fieldnames}"
            )

        rows: list[dict] = []
        for line_num, raw in enumerate(reader, start=2):
            url = (raw.get("url") or "").strip()
            label = (raw.get("label") or "").strip().lower()
            category = (raw.get("category") or "uncategorized").strip()
            if not url:
                continue
            if label not in {"benign", "malicious"}:
                raise ValueError(f"Row {line_num}: invalid label '{label}' (expected 'benign' or 'malicious').")
            rows.append({
                "url": url,
                "category": category,
                "label": label,
                "source": (raw.get("source") or "").strip(),
                "date_collected": (raw.get("date_collected") or "").strip(),
            })
    return rows


def stratified_split(rows: list[dict], tuning_ratio: float, seed: int) -> tuple[list[dict], list[dict]]:
    """Deterministically split rows into (tuning, test) balanced by (category, label)."""
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in rows:
        groups[(row["category"], row["label"])].append(row)

    rng = random.Random(seed)
    tuning: list[dict] = []
    test: list[dict] = []

    for key in sorted(groups.keys()):
        bucket = list(groups[key])
        rng.shuffle(bucket)
        if len(bucket) == 1:
            tuning.append(bucket[0])
            continue
        cut = max(1, min(len(bucket) - 1, round(len(bucket) * tuning_ratio)))
        tuning.extend(bucket[:cut])
        test.extend(bucket[cut:])

    return tuning, test


def safe_div(numerator: int, denominator: int) -> float | None:
    return (numerator / denominator) if denominator > 0 else None


def evaluate_rows(rows: list[dict]) -> dict:
    tp = fp = fn = tn = 0
    wrong_cases: list[dict] = []
    by_category: dict[str, dict[str, int]] = defaultdict(lambda: {"TP": 0, "FP": 0, "FN": 0, "TN": 0, "total": 0})

    for row in rows:
        parsed = parse_qr_content(row["url"])
        # External APIs and verified_threats are strictly OFF during evaluation
        analysis = analyze_content(parsed, verified_indicators=[], check_verified_threats=False)
        predicted_positive = analysis.risk_level in POSITIVE_LEVELS
        actual_positive = row["label"] == "malicious"

        cat_stats = by_category[row["category"]]
        cat_stats["total"] += 1

        if actual_positive and predicted_positive:
            tp += 1
            cat_stats["TP"] += 1
        elif not actual_positive and predicted_positive:
            fp += 1
            cat_stats["FP"] += 1
            wrong_cases.append({
                "error_type": "FP",
                "url": row["url"],
                "category": row["category"],
                "label": row["label"],
                "source": row["source"],
                "predicted_level": analysis.risk_level,
                "risk_score": analysis.risk_score,
                "triggered_rules": [r["rule_id"] for r in analysis.triggered_rules],
            })
        elif actual_positive and not predicted_positive:
            fn += 1
            cat_stats["FN"] += 1
            wrong_cases.append({
                "error_type": "FN",
                "url": row["url"],
                "category": row["category"],
                "label": row["label"],
                "source": row["source"],
                "predicted_level": analysis.risk_level,
                "risk_score": analysis.risk_score,
                "triggered_rules": [r["rule_id"] for r in analysis.triggered_rules],
            })
        else:
            tn += 1
            cat_stats["TN"] += 1

    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)

    return {
        "total_samples": len(rows),
        "positive_definition": "Medium or High risk level",
        "external_apis_enabled": False,
        "verified_threats_enabled": False,
        "thresholds": {
            "RISK_MEDIUM_MIN": cfg.RISK_MEDIUM_MIN,
            "RISK_HIGH_MIN": cfg.RISK_HIGH_MIN,
        },
        "confusion_matrix": {"TP": tp, "FP": fp, "FN": fn, "TN": tn},
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "by_category": dict(by_category),
        "wrong_cases": wrong_cases,
    }


def fmt_metric(val: float | None) -> str:
    return f"{val:.4f} ({val * 100:.2f}%)" if val is not None else "N/A (denominator is 0)"


def write_outputs(split_name: str, report: dict) -> tuple[Path, Path]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_path = RESULTS_DIR / f"eval_{split_name}_{stamp}.json"
    md_path = RESULTS_DIR / f"eval_{split_name}_{stamp}.md"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    cm = report["confusion_matrix"]
    lines = [
        f"# QRShield Evaluation Report (`{split_name}` split)",
        "",
        f"- **Samples evaluated:** {report['total_samples']}",
        f"- **External APIs:** OFF | **`verified_threats`:** OFF",
        f"- **Positive prediction:** `{report['positive_definition']}`",
        f"- **Thresholds:** `Medium >= {cfg.RISK_MEDIUM_MIN}`, `High >= {cfg.RISK_HIGH_MIN}`",
        "",
        "## Confusion Matrix & Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| TP (True Positives) | {cm['TP']} |",
        f"| FP (False Positives) | {cm['FP']} |",
        f"| FN (False Negatives) | {cm['FN']} |",
        f"| TN (True Negatives) | {cm['TN']} |",
        f"| **Precision** = TP / (TP + FP) | {fmt_metric(report['precision'])} |",
        f"| **Recall** = TP / (TP + FN) | {fmt_metric(report['recall'])} |",
        "",
        "## Breakdown by Category",
        "",
        "| Category | Total | TP | FP | FN | TN |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for cat, stats in sorted(report["by_category"].items()):
        lines.append(
            f"| {cat} | {stats['total']} | {stats['TP']} | {stats['FP']} | {stats['FN']} | {stats['TN']} |"
        )

    lines.extend(["", "## Wrong Cases (FP & FN)", ""])
    if not report["wrong_cases"]:
        lines.append("None — all evaluated rows matched their labels.")
    else:
        lines.append("| Type | Category | Score | Predicted | Rules | URL |")
        lines.append("|---|---|---:|---|---|---|")
        for case in report["wrong_cases"]:
            rules_str = ", ".join(case["triggered_rules"]) or "none"
            lines.append(
                f"| {case['error_type']} | {case['category']} | {case['risk_score']} "
                f"| {case['predicted_level']} | `{rules_str}` | `{case['url']}` |"
            )

    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return json_path, md_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate QRShield static rule engine.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET, help="Path to dataset.csv")
    parser.add_argument("--split", choices=["tuning", "test", "all"], default="tuning")
    parser.add_argument("--tuning-ratio", type=float, default=0.5)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    rows = load_dataset(args.dataset)
    if not rows:
        print(
            "dataset.csv currently contains no data rows.\n"
            "Please add real URLs following evaluation/README.md, then re-run evaluate.py."
        )
        return 0

    tuning_rows, test_rows = stratified_split(rows, args.tuning_ratio, args.seed)
    chosen = rows if args.split == "all" else (tuning_rows if args.split == "tuning" else test_rows)
    if not chosen:
        print(f"The '{args.split}' split is empty. Add more rows to dataset.csv.")
        return 0

    report = evaluate_rows(chosen)
    report["split"] = args.split
    report["seed"] = args.seed
    report["tuning_size"] = len(tuning_rows)
    report["test_size"] = len(test_rows)

    json_path, md_path = write_outputs(args.split, report)
    cm = report["confusion_matrix"]

    print(f"=== QRShield Evaluation ({args.split} split: {len(chosen)}/{len(rows)} rows) ===")
    print(f"TP={cm['TP']}  FP={cm['FP']}  FN={cm['FN']}  TN={cm['TN']}")
    print(f"Precision: {fmt_metric(report['precision'])}")
    print(f"Recall:    {fmt_metric(report['recall'])}")
    print(f"Wrong cases: {len(report['wrong_cases'])}")
    print(f"Saved JSON: {json_path}")
    print(f"Saved MD:   {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
