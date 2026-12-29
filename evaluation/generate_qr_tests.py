"""
QR code decoding accuracy test suite (Task 3).

- Uses real sample URLs from evaluation/dataset.csv when populated; falls back
  to clearly labelled RFC 2606 synthetic URLs if dataset.csv is still empty.
- Tests QRShield's exact decoder (app.services.qr_decoder.decode_qr_image).
- Includes: clean QR, small (140px), Gaussian-blurred, low-contrast,
  rotated (15° and 90°), multi-QR composite, Wi-Fi, EMVCo/LANKAQR, plain text,
  and NEGATIVE no-QR images (blank & sharp checkerboard).

Requires evaluation-only helper:
    pip install qrcode[pil]
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import cv2
import numpy as np

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.content_parser import crc16_ccitt_false, parse_qr_content  # noqa: E402
from app.services.qr_decoder import QRDecodeError, decode_qr_image  # noqa: E402

try:
    import qrcode
except ImportError:
    print("Missing dependency: qrcode[pil]. Install with: pip install qrcode[pil]")
    raise SystemExit(1)

DATASET_PATH = SCRIPT_DIR / "dataset.csv"
OUT_DIR = SCRIPT_DIR / "generated_qr"
RESULTS_DIR = SCRIPT_DIR / "results"


def _load_sample_urls(max_count: int = 3) -> tuple[list[str], str]:
    urls: list[str] = []
    if DATASET_PATH.exists():
        with DATASET_PATH.open("r", encoding="utf-8-sig", newline="") as fh:
            for row in csv.DictReader(fh):
                val = (row.get("url") or "").strip()
                if val.startswith(("http://", "https://")) and len(val) <= 180 and val not in urls:
                    urls.append(val)
                if len(urls) >= max_count:
                    break
    if urls:
        return urls, "evaluation/dataset.csv"
    return [
        "https://portal.university.example/home",
        "https://library.university.example/catalog",
    ], "RFC 2606 synthetic fallback (dataset.csv empty)"


def _tlv(tag: str, val: str) -> str:
    return f"{tag}{len(val):02d}{val}"


def _sample_lankaqr() -> str:
    body = (
        _tlv("00", "01")
        + _tlv("01", "11")
        + _tlv("26", _tlv("00", "lk.lankaqr.demo") + _tlv("01", "0001234567"))
        + _tlv("52", "5411")
        + _tlv("53", "144")
        + _tlv("58", "LK")
        + _tlv("59", "Demo Bookshop")
        + _tlv("60", "Colombo")
    )
    prefix = body + "6304"
    return prefix + crc16_ccitt_false(prefix)


def _make_qr_bgr(payload: str, box_size: int = 8, border: int = 4) -> np.ndarray:
    qr = qrcode.QRCode(box_size=box_size, border=border)
    qr.add_data(payload)
    qr.make(fit=True)
    pil_img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    return cv2.cvtColor(np.array(pil_img), cv2.COLOR_RGB2BGR)


def _rotate_image(img: np.ndarray, angle: float) -> np.ndarray:
    h, w = img.shape[:2]
    center = (w / 2, h / 2)
    mat = cv2.getRotationMatrix2D(center, angle, 1.0)
    cos_a, sin_a = abs(mat[0, 0]), abs(mat[0, 1])
    new_w = int((h * sin_a) + (w * cos_a))
    new_h = int((h * cos_a) + (w * sin_a))
    mat[0, 2] += (new_w / 2) - center[0]
    mat[1, 2] += (new_h / 2) - center[1]
    return cv2.warpAffine(img, mat, (new_w, new_h), borderValue=(255, 255, 255))


def _to_png_bytes(img: np.ndarray) -> bytes:
    ok, buf = cv2.imencode(".png", img)
    if not ok:
        raise RuntimeError("Failed to encode PNG bytes.")
    return buf.tobytes()


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    sample_urls, url_source = _load_sample_urls(3)
    primary_url = sample_urls[0]
    wifi_payload = "WIFI:T:WPA;S:CampusLibrary;P:DemoOnly123;;"
    payment_payload = _sample_lankaqr()
    text_payload = "QRShield evaluation plain text sample."

    url_qr = _make_qr_bgr(primary_url)
    wifi_qr = _make_qr_bgr(wifi_payload)
    pay_qr = _make_qr_bgr(payment_payload)
    text_qr = _make_qr_bgr(text_payload)

    small_qr = cv2.resize(url_qr, (140, 140), interpolation=cv2.INTER_AREA)
    blur_qr = cv2.GaussianBlur(url_qr, (5, 5), 1.2)
    low_contrast_qr = cv2.convertScaleAbs(url_qr, alpha=0.55, beta=90)
    rot_90_qr = cv2.rotate(url_qr, cv2.ROTATE_90_CLOCKWISE)
    rot_15_qr = _rotate_image(url_qr, 15.0)

    # Multi-QR composite
    h = max(url_qr.shape[0], text_qr.shape[0])
    pad_url = cv2.copyMakeBorder(url_qr, 0, h - url_qr.shape[0], 0, 24, cv2.BORDER_CONSTANT, value=(255, 255, 255))
    pad_text = cv2.copyMakeBorder(text_qr, 0, h - text_qr.shape[0], 24, 0, cv2.BORDER_CONSTANT, value=(255, 255, 255))
    multi_qr = np.hstack([pad_url, pad_text])

    # Negative (no-QR) images
    blank_img = np.full((300, 300, 3), 245, dtype=np.uint8)
    checker_img = np.zeros((300, 300, 3), dtype=np.uint8)
    for y in range(0, 300, 15):
        for x in range(0, 300, 15):
            if ((x // 15) + (y // 15)) % 2 == 0:
                checker_img[y : y + 15, x : x + 15] = 255

    # (name, image, expected_payloads, expect_decode_error_codes)
    cases = [
        ("clean_url", url_qr, [primary_url], None),
        ("clean_wifi", wifi_qr, [wifi_payload], None),
        ("clean_lankaqr", pay_qr, [payment_payload], None),
        ("clean_text", text_qr, [text_payload], None),
        ("small_140px", small_qr, [primary_url], None),
        ("gaussian_blur", blur_qr, [primary_url], None),
        ("low_contrast", low_contrast_qr, [primary_url], None),
        ("rotated_90deg", rot_90_qr, [primary_url], None),
        ("rotated_15deg", rot_15_qr, [primary_url], None),
        ("multi_qr_composite", multi_qr, [primary_url, text_payload], None),
        ("negative_blank_no_qr", blank_img, [], {"qr_unreadable_blurry", "no_qr_found"}),
        ("negative_checkerboard_no_qr", checker_img, [], {"no_qr_found"}),
    ]

    results = []
    passed = 0

    for name, img, expected_payloads, expect_error_codes in cases:
        file_path = OUT_DIR / f"{name}.png"
        png_bytes = _to_png_bytes(img)
        file_path.write_bytes(png_bytes)

        try:
            decoded = decode_qr_image(file_path.name, png_bytes)
            if expect_error_codes is not None:
                row_pass = False
                note = f"Expected rejection {sorted(expect_error_codes)}, but decoded {len(decoded.payloads)} payload(s)."
            else:
                row_pass = set(expected_payloads).issubset(set(decoded.payloads))
                ctype = (
                    "multiple" if len(decoded.payloads) > 1
                    else parse_qr_content(decoded.primary_payload).content_type
                )
                note = f"step={decoded.preprocessing_step}, type={ctype}, count={len(decoded.payloads)}"
            if row_pass:
                passed += 1
            results.append({
                "case": name,
                "passed": row_pass,
                "expected": "reject_no_qr" if expect_error_codes else "decode",
                "preprocessing_step": decoded.preprocessing_step,
                "blur_score": round(decoded.blur_score, 2),
                "note": note,
            })
        except QRDecodeError as err:
            if expect_error_codes is not None and err.code in expect_error_codes:
                row_pass = True
                passed += 1
                note = f"Correctly rejected ({err.code})"
            else:
                row_pass = False
                note = f"Unexpected error ({err.code}): {err.message}"
            results.append({
                "case": name,
                "passed": row_pass,
                "expected": "reject_no_qr" if expect_error_codes else "decode",
                "preprocessing_step": None,
                "blur_score": None,
                "note": note,
            })

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "url_source": url_source,
        "sample_url_used": primary_url,
        "passed": passed,
        "total": len(cases),
        "success_rate": round(passed / len(cases), 4),
        "cases": results,
    }

    out_json = RESULTS_DIR / "qr_decode_test_results.json"
    out_md = RESULTS_DIR / "qr_decode_test_results.md"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    md_lines = [
        "# QRShield QR Decode Test Report",
        "",
        f"- **URL source:** `{url_source}`",
        f"- **Success rate:** **{passed}/{len(cases)} ({summary['success_rate'] * 100:.1f}%)**",
        "",
        "| Test Case | Expected | Result | Detail |",
        "|---|---|---|---|",
    ]
    for r in results:
        md_lines.append(f"| `{r['case']}` | {r['expected']} | {'PASS' if r['passed'] else 'FAIL'} | {r['note']} |")
    out_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    print(f"QR Decode Tests: {passed}/{len(cases)} passed ({summary['success_rate'] * 100:.1f}%) [source: {url_source}]")
    for r in results:
        print(f"  [{'PASS' if r['passed'] else 'FAIL'}] {r['case']}: {r['note']}")
    print(f"Saved: {out_json}")
    print(f"Saved: {out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
