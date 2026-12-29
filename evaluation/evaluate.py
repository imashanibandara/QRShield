"""
QRShield rule-engine evaluation script (Task 2).

Uses the EXACT same rule engine as the live Flask app (imported directly):
- External APIs: OFF
- verified_threats lookup: OFF
- Positive class: 'Medium' or 'High' risk level
- Balanced 50/50 tuning/test split (honours the CSV 'split' column when present)
- Outputs: TP, FP, FN, TN, Precision, Recall, F1-score, wrong-predictions CSV,
  OpenCV-rendered confusion matrix PNG chart, and short error-analysis summary.md.
- Never invents data or results.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import cv2
import numpy as np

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
            split_val = (raw.get("split") or "").strip().lower()
            if not url:
                continue
            if label not in {"benign", "malicious"}:
                raise ValueError(f"Row {line_num}: invalid label '{label}' (expected 'benign' or 'malicious').")
            if split_val and split_val not in {"tuning", "test"}:
                raise ValueError(f"Row {line_num}: invalid split '{split_val}' (expected 'tuning' or 'test').")
            rows.append({
                "url": url,
                "category": category,
                "label": label,
                "source": (raw.get("source") or "").strip(),
                "date_collected": (raw.get("date_collected") or "").strip(),
                "split": split_val,
            })
    return rows


def _extract_domain(raw_url: str) -> str:
    try:
        host = (urlsplit(raw_url.strip()).hostname or "").lower().rstrip(".")
        return host.removeprefix("www.") or raw_url.strip().lower()
    except ValueError:
        return raw_url.strip().lower()


def resolve_splits(rows: list[dict], seed: int) -> tuple[list[dict], list[dict], str]:
    """Use CSV 'split' column if all rows specify it; else domain-grouped 50/50 split."""
    if rows and all(r["split"] in {"tuning", "test"} for r in rows):
        tuning = [r for r in rows if r["split"] == "tuning"]
        test = [r for r in rows if r["split"] == "test"]
        return tuning, test, "csv_split_column"

    buckets: dict[tuple[str, str], dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        buckets[(row["category"], row["label"])][_extract_domain(row["url"])].append(row)

    rng = random.Random(seed)
    domain_assignment: dict[str, str] = {}
    tuning, test = [], []
    for key in sorted(buckets.keys()):
        dom_map = buckets[key]
        domains = list(dom_map.keys())
        rng.shuffle(domains)
        t_n = e_n = 0
        for dom in domains:
            dom_rows = dom_map[dom]
            if dom in domain_assignment:
                chosen = domain_assignment[dom]
            elif t_n <= e_n:
                chosen = "tuning"
            else:
                chosen = "test"
            domain_assignment[dom] = chosen
            if chosen == "tuning":
                tuning.extend(dom_rows)
                t_n += len(dom_rows)
            else:
                test.extend(dom_rows)
                e_n += len(dom_rows)
    return tuning, test, f"domain_grouped_50_50_seed_{seed}"


def safe_div(num: float, den: float) -> float | None:
    return (num / den) if den > 0 else None


def evaluate_rows(rows: list[dict]) -> dict:
    tp = fp = fn = tn = 0
    wrong_cases: list[dict] = []
    by_category: dict[str, dict[str, int]] = defaultdict(lambda: {"TP": 0, "FP": 0, "FN": 0, "TN": 0, "total": 0})

    for row in rows:
        parsed = parse_qr_content(row["url"])
        # Strictly turn verified_threats and external APIs OFF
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
                "triggered_rules": ";".join(r["rule_id"] for r in analysis.triggered_rules),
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
                "triggered_rules": ";".join(r["rule_id"] for r in analysis.triggered_rules),
            })
        else:
            tn += 1
            cat_stats["TN"] += 1

    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    accuracy = safe_div(tp + tn, tp + tn + fp + fn)
    f1 = (
        safe_div(2 * precision * recall, precision + recall)
        if precision is not None and recall is not None
        else None
    )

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
        "accuracy": round(accuracy, 4) if accuracy is not None else None,
        "precision": round(precision, 4) if precision is not None else None,
        "recall": round(recall, 4) if recall is not None else None,
        "f1_score": round(f1, 4) if f1 is not None else None,
        "by_category": dict(by_category),
        "wrong_cases": wrong_cases,
    }


def render_confusion_matrix_png(cm: dict[str, int], split_name: str, out_path: Path) -> None:
    """Render a clean 2x2 confusion matrix chart using OpenCV (no matplotlib dependency)."""
    w, h = 680, 480
    img = np.full((h, w, 3), (28, 13, 16), dtype=np.uint8)  # Obsidian-ish BGR (#100D1C)

    font = cv2.FONT_HERSHEY_SIMPLEX
    cv2.putText(img, f"QRShield Confusion Matrix ({split_name})", (36, 48), font, 0.85, (255, 243, 245), 2, cv2.LINE_AA)
    cv2.putText(img, "Positive = Medium or High  |  verified_threats & External APIs OFF", (36, 78), font, 0.48, (181, 161, 161), 1, cv2.LINE_AA)

    # Labels
    cv2.putText(img, "Predicted: Malicious", (200, 128), font, 0.55, (250, 139, 167), 1, cv2.LINE_AA)
    cv2.putText(img, "Predicted: Benign", (435, 128), font, 0.55, (250, 139, 167), 1, cv2.LINE_AA)
    cv2.putText(img, "Actual:", (36, 215), font, 0.52, (181, 161, 161), 1, cv2.LINE_AA)
    cv2.putText(img, "Malicious", (36, 240), font, 0.58, (255, 243, 245), 1, cv2.LINE_AA)
    cv2.putText(img, "Actual:", (36, 355), font, 0.52, (181, 161, 161), 1, cv2.LINE_AA)
    cv2.putText(img, "Benign", (36, 380), font, 0.58, (255, 243, 245), 1, cv2.LINE_AA)

    cells = [
        (170, 150, 225, 125, "TP", cm["TP"], (64, 92, 34), (153, 211, 52)),     # Green tint
        (415, 150, 225, 125, "FN", cm["FN"], (48, 42, 92), (113, 113, 248)),    # Coral tint
        (170, 295, 225, 125, "FP", cm["FP"], (30, 62, 92), (36, 191, 251)),     # Amber tint
        (415, 295, 225, 125, "TN", cm["TN"], (68, 48, 44), (250, 139, 167)),    # Purple tint
    ]
    for x, y, cw, ch, label, val, bg_bgr, fg_bgr in cells:
        cv2.rectangle(img, (x, y), (x + cw, y + ch), bg_bgr, -1)
        cv2.rectangle(img, (x, y), (x + cw, y + ch), fg_bgr, 2)
        cv2.putText(img, label, (x + 18, y + 36), font, 0.72, fg_bgr, 2, cv2.LINE_AA)
        cv2.putText(img, str(val), (x + 82, y + 92), font, 1.45, (255, 243, 245), 3, cv2.LINE_AA)

    cv2.imwrite(str(out_path), img)


def _fmt_metric(val: float | None) -> str:
    return f"{val:.4f} ({val * 100:.2f}%)" if val is not None else "N/A (denominator is 0)"


def _build_error_analysis_lines(wrong_cases: list[dict]) -> list[str]:
    fps = [c for c in wrong_cases if c["error_type"] == "FP"]
    fns = [c for c in wrong_cases if c["error_type"] == "FN"]
    lines: list[str] = ["## Why Errors Happened (Automated Analysis)", ""]

    if not wrong_cases:
        lines.append("No misclassifications occurred on this split.")
        return lines

    if fps:
        fp_rules: Counter[str] = Counter()
        for c in fps:
            for r in (c["triggered_rules"].split(";") if c["triggered_rules"] else []):
                if r:
                    fp_rules[r] += 1
        top_fp = ", ".join(f"`{k}` ({v}x)" for k, v in fp_rules.most_common(5)) or "none"
        lines.append(
            f"- **False Positives ({len(fps)}):** Legitimate URLs scored >= {cfg.RISK_MEDIUM_MIN}. "
            f"Most common rules triggered on benign URLs: {top_fp}. "
            "Often caused by long query strings, authentication words (`login`/`verify`) on genuine portals, or multiple subdomains."
        )
    else:
        lines.append("- **False Positives (0):** No benign URLs were misclassified.")

    if fns:
        fn_zero = sum(1 for c in fns if not c["triggered_rules"])
        lines.append(
            f"- **False Negatives ({len(fns)}):** Malicious URLs scored below {cfg.RISK_MEDIUM_MIN} "
            f"({fn_zero} triggered **zero** static rules). "
            "Static URL heuristics cannot see page content, redirects, or compromised legitimate HTTPS domains — "
            "this is an inherent limit of offline rule-based detection without live threat lists."
        )
    else:
        lines.append("- **False Negatives (0):** All malicious URLs were caught.")

    return lines


def write_outputs(split_name: str, report: dict) -> dict[str, Path]:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    json_path = RESULTS_DIR / f"eval_{split_name}_{stamp}.json"
    csv_path = RESULTS_DIR / f"wrong_predictions_{split_name}_{stamp}.csv"
    png_path = RESULTS_DIR / f"confusion_matrix_{split_name}_{stamp}.png"
    md_path = RESULTS_DIR / f"summary_{split_name}_{stamp}.md"

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        fields = ["error_type", "url", "category", "label", "source", "predicted_level", "risk_score", "triggered_rules"]
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(report["wrong_cases"])

    render_confusion_matrix_png(report["confusion_matrix"], split_name, png_path)

    cm = report["confusion_matrix"]
    lines = [
        f"# QRShield Evaluation Summary (`{split_name}` split)",
        "",
        f"- **Samples evaluated:** {report['total_samples']}",
        f"- **Split method:** `{report['split_method']}`",
        "- **External APIs:** OFF | **`verified_threats`:** OFF",
        f"- **Positive prediction:** `{report['positive_definition']}`",
        f"- **Thresholds:** `Medium >= {cfg.RISK_MEDIUM_MIN}`, `High >= {cfg.RISK_HIGH_MIN}`",
        "",
        "## Metrics & Confusion Matrix",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| TP (True Positives) | {cm['TP']} |",
        f"| FP (False Positives) | {cm['FP']} |",
        f"| FN (False Negatives) | {cm['FN']} |",
        f"| TN (True Negatives) | {cm['TN']} |",
        f"| **Accuracy** = (TP + TN) / Total | {_fmt_metric(report['accuracy'])} |",
        f"| **Precision** = TP / (TP + FP) | {_fmt_metric(report['precision'])} |",
        f"| **Recall** = TP / (TP + FN) | {_fmt_metric(report['recall'])} |",
        f"| **F1-score** | {_fmt_metric(report['f1_score'])} |",
        "",
        f"Confusion matrix chart: `{png_path.name}`  ",
        f"Wrong predictions CSV: `{csv_path.name}`",
        "",
        "## Breakdown by Category",
        "",
        "| Category | Total | TP | FP | FN | TN |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for cat, stats in sorted(report["by_category"].items()):
        lines.append(f"| {cat} | {stats['total']} | {stats['TP']} | {stats['FP']} | {stats['FN']} | {stats['TN']} |")

    lines.append("")
    lines.extend(_build_error_analysis_lines(report["wrong_cases"]))
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {"json": json_path, "csv": csv_path, "png": png_path, "md": md_path}


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate QRShield static rule engine.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--split", choices=["tuning", "test", "all"], default="tuning")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    rows = load_dataset(args.dataset)
    if not rows:
        print(
            "evaluation/dataset.csv currently contains 0 data rows.\n"
            "Collect real URLs using evaluation/collect_dataset.py (see evaluation/README.md), then re-run."
        )
        return 0

    tuning_rows, test_rows, split_method = resolve_splits(rows, args.seed)
    chosen = rows if args.split == "all" else (tuning_rows if args.split == "tuning" else test_rows)
    if not chosen:
        print(f"The '{args.split}' split is empty. Populate more rows in dataset.csv.")
        return 0

    report = evaluate_rows(chosen)
    report["split"] = args.split
    report["split_method"] = split_method
    report["tuning_size"] = len(tuning_rows)
    report["test_size"] = len(test_rows)

    paths = write_outputs(args.split, report)
    cm = report["confusion_matrix"]
    print(f"=== QRShield Evaluation ({args.split}: {len(chosen)}/{len(rows)} rows, {split_method}) ===")
    print(f"TP={cm['TP']}  FP={cm['FP']}  FN={cm['FN']}  TN={cm['TN']}")
    print(f"Accuracy:  {_fmt_metric(report['accuracy'])}")
    print(f"Precision: {_fmt_metric(report['precision'])}")
    print(f"Recall:    {_fmt_metric(report['recall'])}")
    print(f"F1-score:  {_fmt_metric(report['f1_score'])}")
    print(f"Wrong predictions CSV: {paths['csv']}")
    print(f"Confusion matrix PNG:  {paths['png']}")
    print(f"Summary Markdown:      {paths['md']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
