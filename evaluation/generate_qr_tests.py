"""
Generate synthetic QR code test images and verify QRShield's OpenCV decoder.

Requires the evaluation-only package:
    pip install qrcode[pil]

Saves generated PNGs under evaluation/generated_qr/ (gitignored) and writes a
summary JSON/Markdown report under evaluation/results/.
"""

from __future__ import annotations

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

OUT_DIR = SCRIPT_DIR / "generated_qr"
RESULTS_DIR = SCRIPT_DIR / "results"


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


def _to_png_bytes(img: np.ndarray) -> bytes:
    ok, buf = cv2.imencode(".png", img)
    if not ok:
        raise RuntimeError("Failed to encode PNG bytes.")
    return buf.tobytes()


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    url_payload = "https://portal.university.example/home"
    wifi_payload = "WIFI:T:WPA;S:CampusLibrary;P:DemoOnly123;;"
    payment_payload = _sample_lankaqr()
    text_payload = "QRShield evaluation plain text sample."

    # Build clean, small, blurred, low-contrast, and multi-QR composite cases
    url_qr = _make_qr_bgr(url_payload)
    wifi_qr = _make_qr_bgr(wifi_payload)
    pay_qr = _make_qr_bgr(payment_payload)
    text_qr = _make_qr_bgr(text_payload)

    small_qr = cv2.resize(url_qr, (140, 140), interpolation=cv2.INTER_AREA)
    blur_qr = cv2.GaussianBlur(url_qr, (5, 5), 1.2)
    low_contrast_qr = cv2.convertScaleAbs(url_qr, alpha=0.55, beta=90)

    # Side-by-side multi-QR composite
    h = max(url_qr.shape[0], text_qr.shape[0])
    pad_url = cv2.copyMakeBorder(url_qr, 0, h - url_qr.shape[0], 0, 20, cv2.BORDER_CONSTANT, value=(255, 255, 255))
    pad_text = cv2.copyMakeBorder(text_qr, 0, h - text_qr.shape[0], 20, 0, cv2.BORDER_CONSTANT, value=(255, 255, 255))
    multi_qr = np.hstack([pad_url, pad_text])

    cases = [
        ("clean_url", url_qr, [url_payload], "url"),
        ("clean_wifi", wifi_qr, [wifi_payload], "wifi"),
        ("clean_lankaqr", pay_qr, [payment_payload], "payment"),
        ("clean_text", text_qr, [text_payload], "text"),
        ("small_url_140px", small_qr, [url_payload], "url"),
        ("gaussian_blur_url", blur_qr, [url_payload], "url"),
        ("low_contrast_url", low_contrast_qr, [url_payload], "url"),
        ("multi_qr_composite", multi_qr, [url_payload, text_payload], "multiple"),
    ]

    results = []
    passed = 0

    for name, img, expected_payloads, expected_type in cases:
        file_path = OUT_DIR / f"{name}.png"
        png_bytes = _to_png_bytes(img)
        file_path.write_bytes(png_bytes)

        try:
            decoded = decode_qr_image(file_path.name, png_bytes)
            ok = set(expected_payloads).issubset(set(decoded.payloads))
            detected_type = (
                "multiple" if len(decoded.payloads) > 1
                else parse_qr_content(decoded.primary_payload).content_type
            )
            type_ok = detected_type == expected_type
            row_pass = ok and type_ok
            if row_pass:
                passed += 1
            results.append({
                "case": name,
                "passed": row_pass,
                "preprocessing_step": decoded.preprocessing_step,
                "blur_score": round(decoded.blur_score, 2),
                "decoded_count": len(decoded.payloads),
                "detected_type": detected_type,
                "error": None,
            })
        except QRDecodeError as err:
            results.append({
                "case": name,
                "passed": False,
                "preprocessing_step": None,
                "blur_score": None,
                "decoded_count": 0,
                "detected_type": None,
                "error": f"{err.code}: {err.message}",
            })

    summary = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "passed": passed,
        "total": len(cases),
        "accuracy": round(passed / len(cases), 4),
        "cases": results,
    }

    out_json = RESULTS_DIR / "qr_decode_test_results.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"QR Decode Test Results: {passed}/{len(cases)} passed ({summary['accuracy'] * 100:.1f}%)")
    for r in results:
        status = "PASS" if r["passed"] else "FAIL"
        detail = r["error"] or f"step={r['preprocessing_step']}, type={r['detected_type']}, count={r['decoded_count']}"
        print(f"  [{status}] {r['case']}: {detail}")
    print(f"Saved: {out_json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
