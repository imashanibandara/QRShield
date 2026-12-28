"""
Phase 3 tests: QR image validation, OpenCV decoding, blurry & multi-QR handling.
"""

from __future__ import annotations

import cv2
import numpy as np
import pytest

from app.services.qr_decoder import QRDecodeError, decode_qr_image


def _encode_png(image: np.ndarray) -> bytes:
    ok, buf = cv2.imencode(".png", image)
    assert ok
    return buf.tobytes()


def test_rejects_empty_file():
    with pytest.raises(QRDecodeError) as exc:
        decode_qr_image("qr.png", b"")
    assert exc.value.code == "empty_file"


def test_rejects_oversized_file():
    with pytest.raises(QRDecodeError) as exc:
        decode_qr_image("qr.png", b"\x89PNG\r\n\x1a\n" + b"0" * 2048, max_bytes=1024)
    assert exc.value.code == "file_too_large"
    assert exc.value.status_code == 413


def test_rejects_wrong_extension():
    with pytest.raises(QRDecodeError) as exc:
        decode_qr_image("payload.pdf", b"%PDF-1.7 fake file content")
    assert exc.value.code == "invalid_file_type"


def test_rejects_spoofed_png_magic_bytes():
    with pytest.raises(QRDecodeError) as exc:
        decode_qr_image("evil.png", b"<html><script>alert(1)</script></html>")
    assert exc.value.code == "invalid_image_content"


def test_rejects_corrupt_image_with_png_header():
    with pytest.raises(QRDecodeError) as exc:
        decode_qr_image("broken.png", b"\x89PNG\r\n\x1a\nnot-real-png-data")
    assert exc.value.code == "corrupt_image"


def test_reports_blurry_when_blank_or_low_detail_has_no_qr():
    blank = np.full((300, 300, 3), 240, dtype=np.uint8)
    with pytest.raises(QRDecodeError) as exc:
        decode_qr_image("blank.png", _encode_png(blank))
    assert exc.value.code == "qr_unreadable_blurry"
    assert exc.value.status_code == 422


def test_reports_no_qr_found_on_sharp_non_qr_image():
    # Checkerboard gives high Laplacian variance (sharp) but contains no QR code
    sharp = np.zeros((300, 300, 3), dtype=np.uint8)
    for y in range(0, 300, 15):
        for x in range(0, 300, 15):
            if ((x // 15) + (y // 15)) % 2 == 0:
                sharp[y : y + 15, x : x + 15] = 255
    with pytest.raises(QRDecodeError) as exc:
        decode_qr_image("checker.png", _encode_png(sharp))
    assert exc.value.code == "no_qr_found"
    assert exc.value.status_code == 422


def test_handles_multiple_qr_codes_via_detector(monkeypatch):
    class FakeDetector:
        def detectAndDecodeMulti(self, _img):
            return True, ("https://one.example", "https://two.example", "https://one.example"), None, None

        def detectAndDecode(self, _img):
            return "", None, None

    monkeypatch.setattr(cv2, "QRCodeDetector", FakeDetector)
    img = np.full((250, 250, 3), 255, dtype=np.uint8)
    result = decode_qr_image("multi.png", _encode_png(img))

    assert result.multiple_detected is True
    assert result.payloads == ["https://one.example", "https://two.example"]
    assert any("2 different QR codes" in w for w in result.warnings)


def test_real_qr_image_decodes_cleanly_when_qrcode_installed():
    qrcode = pytest.importorskip("qrcode")
    qr_img = qrcode.make("https://university.example/portal").convert("RGB")
    arr = cv2.cvtColor(np.array(qr_img), cv2.COLOR_RGB2BGR)
    result = decode_qr_image("real_qr.png", _encode_png(arr))

    assert result.multiple_detected is False
    assert result.payloads == ["https://university.example/portal"]


def test_real_blurry_qr_still_recovers_when_qrcode_installed():
    qrcode = pytest.importorskip("qrcode")
    qr_img = qrcode.make("WIFI:T:WPA;S:CampusWiFi;P:TestPass123;;").convert("RGB")
    arr = cv2.cvtColor(np.array(qr_img), cv2.COLOR_RGB2BGR)
    blurred = cv2.GaussianBlur(arr, (7, 7), 1.5)
    result = decode_qr_image("blurry_qr.png", _encode_png(blurred))

    assert result.payloads == ["WIFI:T:WPA;S:CampusWiFi;P:TestPass123;;"]
