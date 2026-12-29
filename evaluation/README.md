# QRShield Evaluation Guide

> **Academic integrity rule:** `dataset.csv` ships with **only the header row** (`url,category,label,source,date_collected,split`). Never invent URLs, labels, or evaluation results. Always collect real data from reliable sources and **never open or visit phishing URLs in your browser**.

## 1. Feed Access & Usage Terms (Checked Against Official Docs)

| Source | Format | Terms & Notes |
|---|---|---|
| **OpenPhish Community Feed** (`https://openphish.com/feed.txt`) | Plain text URLs, updated every 12 hours | **Non-commercial / personal / academic research only.** Do not use for commercial security operations without a paid license. (`https://openphish.com/terms.html`) |
| **PhishTank** (`https://data.phishtank.com/data/online-valid.csv`) | Hourly CSV/JSON/XML dumps | Operated by Cisco Talos. Register a **free app key** to avoid heavy unauthenticated throttling (`HTTP 509`). Send a descriptive `User-Agent` header. Provided as-is. (`https://phishtank.net/developer_info.php`) |
| **Benign URLs** | Manual text file (`benign_urls.txt`) | Collect ~150 real URLs from official university sites and genuine login/payment pages — **include long/complex URLs with query parameters**, not only short home pages! |
| **Fraudulent Payment URLs** | Optional | Include **only** if you have a reliable verified source (otherwise stick to verified phishing feeds and note this limitation honestly in your report). |

## 2. Collect & Build `evaluation/dataset.csv`

Create `evaluation/benign_urls.txt` (one genuine URL per line), then run:

```powershell
cd c:\Users\user\OneDrive\Desktop\qrshield\backend
.venv\Scripts\Activate.ps1

# Combine your real benign URLs + OpenPhish Community Feed (non-commercial research)
python ..\evaluation\collect_dataset.py --benign-file ..\evaluation\benign_urls.txt --fetch-openphish --malicious-limit 150

# OR use a PhishTank CSV you downloaded manually:
python ..\evaluation\collect_dataset.py --benign-file ..\evaluation\benign_urls.txt --phishtank-csv path\to\online-valid.csv --malicious-limit 150
```

`collect_dataset.py` removes duplicates, **never visits individual URLs**, and assigns a balanced 50/50 `tuning` / `test` split in the `split` column.

## 3. Run Rule Engine Evaluation (Task 2)

```powershell
# 1. Tune weights/thresholds ONLY on the tuning set
python ..\evaluation\evaluate.py --split tuning

# 2. Freeze rules, then run ONCE on the held-out test set for your report
python ..\evaluation\evaluate.py --split test
```

Saves to `evaluation/results/`:
- `eval_<split>_<timestamp>.json` (full metrics & confusion matrix)
- `wrong_predictions_<split>_<timestamp>.csv` (every FP and FN case)
- `confusion_matrix_<split>_<timestamp>.png` (2×2 visual chart, rendered via OpenCV — zero extra packages)
- `summary_<split>_<timestamp>.md` (metrics, F1-score, category breakdown & error-cause analysis)

## 4. Run QR Decode Tests (Task 3)

```powershell
python ..\evaluation\generate_qr_tests.py
```

Generates clean, small, blurred, low-contrast, rotated (`15°` and `90°`), multi-QR, and negative **no-QR** images (sampling real URLs from `dataset.csv` when populated), decodes them with `app.services.qr_decoder.decode_qr_image`, and saves `qr_decode_test_results.json` + `.md`.

**Latest real run (2026-12-29, using real URLs from `evaluation/dataset.csv`):**
- **Dataset:** `266` unique URLs (`119` benign, `147` malicious from OpenPhish Community Feed), domain-grouped split `tuning=134` / `test=132` (`domain overlap = 0`).
- **Tuning set (baseline → tuned):** Recall `12.16%` → **`44.59%`**, Precision `90.00%` → **`97.06%`**, F1 `21.43%` → **`61.11%`**, Accuracy `50.75%` → **`68.66%`** (`TP=33, FP=1, FN=41, TN=59`).
- **Final held-out `test` set (frozen rules, run once):** `TP=27, FP=0, FN=46, TN=59` | **Accuracy `65.15%`** | **Precision `100.00%`** | **Recall `36.99%`** | **F1-score `54.00%`**.
- **QR decode suite:** **`12/12 (100.0%)`** — all 10 QR cases decoded on `original`, and both negative no-QR images (`blank`, `checkerboard`) were correctly rejected.
