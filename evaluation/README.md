# QRShield Evaluation Guide

> **Academic integrity rule:** `dataset.csv` ships with **only the header row**. Populate it with **real URLs** collected from reliable sources before running `evaluate.py`. Never invent test data or evaluation metrics.

## 1. Dataset Format (`evaluation/dataset.csv`)

| Column | Allowed values / format |
|---|---|
| `url` | Exact URL string (never open phishing URLs in your browser!) |
| `category` | e.g. `genuine_university`, `genuine_login`, `phishing`, `fraudulent_payment` |
| `label` | `benign` or `malicious` |
| `source` | Where you collected it (e.g. `official_website`, `openphish`, `phishtank`, `urlhaus`) |
| `date_collected` | ISO date `YYYY-MM-DD` |

**Recommended balance:** Collect at least 40–100 genuine URLs (university portals + legitimate login pages) and 40–100 known malicious URLs (known phishing + fraudulent payment URLs) so Precision and Recall are meaningful.

**Safety warning:** Copy URLs as **plain text only** (do not click or visit suspected phishing links on your personal device).

## 2. Tuning Set vs. Final Test Set
`evaluate.py` performs a **deterministic stratified split** (default 50% `tuning` / 50% `test`, grouped by `category` + `label`, seed `42`):
1. Run on `--split tuning` while adjusting weights or thresholds in `backend/app/rules/thresholds.py`.
2. **Freeze** your rules and thresholds before touching the test set.
3. Run **once** on `--split test` to produce the unbiased metrics for your report.

*(External threat-intelligence APIs and `verified_threats` are ALWAYS turned OFF during `evaluate.py`.)*

## 3. Run Commands (PowerShell)

```powershell
cd c:\Users\user\OneDrive\Desktop\qrshield\backend
.venv\Scripts\Activate.ps1

# Evaluate tuning set (while refining rules)
python ..\evaluation\evaluate.py --split tuning

# Evaluate final held-out test set (after freezing rules)
python ..\evaluation\evaluate.py --split test

# Optional: inspect QR decoding accuracy using generated test QR images
# First install evaluation helper once: pip install qrcode[pil]
python ..\evaluation\generate_qr_tests.py
```

Outputs are saved automatically to `evaluation/results/`.
