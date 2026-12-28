"""
QR code image validation and decoding service using OpenCV.

Key security & reliability choices:
- Decodes uploaded image bytes purely in memory (never writes untrusted files to disk).
- Validates BOTH file extension AND binary magic bytes (prevents renamed .exe/.html uploads).
- Enforces file size and pixel dimension limits (guards against decompression bombs).
- Uses a multi-stage OpenCV preprocessing pipeline to recover slightly blurry or
  low-contrast QR codes, and reports a helpful message if the image is too blurry.
- Detects multiple QR codes in a single image so users can inspect ALL payloads.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import cv2
import numpy as np

ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}
MAX_IMAGE_DIMENSION = 6000  # px (guards against decompression bombs)
MAX_DECODED_PAYLOAD_LENGTH = 8192
BLUR_VARIANCE_THRESHOLD = 80.0  # Laplacian variance heuristic for blurry images


class QRDecodeError(Exception):
    """Domain error with a safe machine-readable code and user-friendly message."""

    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


@dataclass
class QRDecodeResult:
    """Structured result returned by decode_qr_image()."""

    payloads: list[str]
    multiple_detected: bool
    preprocessing_step: str
    image_width: int
    image_height: int
    blur_score: float
    warnings: list[str] = field(default_factory=list)

    @property
    def primary_payload(self) -> str:
        return self.payloads[0] if self.payloads else ""

    def to_dict(self) -> dict:
        return {
            "decoded_count": len(self.payloads),
            "multiple_detected": self.multiple_detected,
            "payloads": self.payloads,
            "preprocessing_step": self.preprocessing_step,
            "image_width": self.image_width,
            "image_height": self.image_height,
            "blur_score": round(self.blur_score, 2),
            "warnings": self.warnings,
        }


def _detect_magic_format(data: bytes) -> str | None:
    """Identify supported image formats strictly from their leading magic bytes."""
    if len(data) < 12:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp"
    if data.startswith(b"BM"):
        return "bmp"
    return None


def validate_image_upload(filename: str | None, image_bytes: bytes, max_bytes: int) -> str:
    """
    Validate filename extension, byte size, and magic bytes.
    Returns the detected image format name (e.g. 'png').
    """
    if not image_bytes:
        raise QRDecodeError("empty_file", "Please select a QR code image to upload.", 400)

    if len(image_bytes) > max_bytes:
        max_mb = max(1, round(max_bytes / (1024 * 1024)))
        raise QRDecodeError(
            "file_too_large",
            f"Image is too large. Maximum allowed size is {max_mb} MB.",
            413,
        )

    ext = Path(filename or "").suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        allowed_list = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise QRDecodeError(
            "invalid_file_type",
            f"Unsupported file type. Please upload one of: {allowed_list}.",
            400,
        )

    magic_format = _detect_magic_format(image_bytes)
    if magic_format is None:
        raise QRDecodeError(
            "invalid_image_content",
            "The uploaded file does not appear to be a valid image.",
            400,
        )

    return magic_format


def _load_image_from_bytes(image_bytes: bytes) -> np.ndarray:
    """Decode raw image bytes into an OpenCV BGR array and verify safe dimensions."""
    buffer = np.frombuffer(image_bytes, dtype=np.uint8)
    image = cv2.imdecode(buffer, cv2.IMREAD_COLOR)
    if image is None or image.size == 0:
        raise QRDecodeError(
            "corrupt_image",
            "Could not read the image file. It may be corrupted or unsupported.",
            400,
        )

    height, width = image.shape[:2]
    if width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION:
        raise QRDecodeError(
            "image_dimensions_too_large",
            f"Image dimensions ({width}x{height}) exceed the safe limit of {MAX_IMAGE_DIMENSION}px.",
            400,
        )
    if width < 20 or height < 20:
        raise QRDecodeError(
            "image_too_small",
            "Image is too small to contain a readable QR code.",
            400,
        )

    return image


def _compute_blur_score(gray: np.ndarray) -> float:
    """Variance of the Laplacian: lower values indicate a blurrier image."""
    return float(cv2.Laplacian(gray, cv2.CV_64F).var())


def _extract_payloads(detector: cv2.QRCodeDetector, img: np.ndarray) -> list[str]:
    """
    Run OpenCV multi-QR detection first, falling back to single-QR detection.
    Deduplicates identical strings while preserving order and all distinct QRs.
    """
    found: list[str] = []

    try:
        ok, decoded_info, _points, _ = detector.detectAndDecodeMulti(img)
        if ok and decoded_info:
            for item in decoded_info:
                cleaned = (item or "").strip()
                if cleaned and cleaned not in found:
                    found.append(cleaned)
    except cv2.error:
        # OpenCV occasionally throws on unusual thresholded images; fall back below
        pass

    if not found:
        try:
            text, _points, _ = detector.detectAndDecode(img)
            cleaned = (text or "").strip()
            if cleaned:
                found.append(cleaned)
        except cv2.error:
            pass

    return found


def _build_preprocessing_variants(image: np.ndarray, gray: np.ndarray) -> list[tuple[str, np.ndarray]]:
    """
    Ordered list of progressively stronger OpenCV preprocessing steps.
    Stops as soon as at least one QR code is decoded.
    """
    variants: list[tuple[str, np.ndarray]] = [
        ("original", image),
        ("grayscale", gray),
    ]

    height, width = gray.shape[:2]
    # Upscale small QR screenshots so OpenCV finder patterns are clearer
    if max(height, width) < 800:
        upscaled = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
        variants.append(("upscaled_2x", upscaled))

    # Mild sharpening helps slightly blurry phone photos
    sharpen_kernel = np.array([[0, -1, 0], [-1, 5, -1], [0, -1, 0]], dtype=np.float32)
    sharpened = cv2.filter2D(gray, -1, sharpen_kernel)
    variants.append(("sharpened", sharpened))

    # Adaptive thresholding handles uneven shadows / glare
    adaptive = cv2.adaptiveThreshold(
        gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 9
    )
    variants.append(("adaptive_threshold", adaptive))

    # Otsu binarisation handles low-contrast images
    _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    variants.append(("otsu_threshold", otsu))

    return variants


def decode_qr_image(filename: str | None, image_bytes: bytes, max_bytes: int = 5 * 1024 * 1024) -> QRDecodeResult:
    """
    Validate an uploaded image and decode all QR codes found inside it.

    Raises QRDecodeError with specific user-friendly messages for:
    - empty / oversized / wrong file type / spoofed or corrupt image
    - blurry or unreadable image
    - no QR code detected
    """
    validate_image_upload(filename, image_bytes, max_bytes=max_bytes)
    image = _load_image_from_bytes(image_bytes)
    height, width = image.shape[:2]

    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    blur_score = _compute_blur_score(gray)
    detector = cv2.QRCodeDetector()

    for step_name, candidate in _build_preprocessing_variants(image, gray):
        payloads = _extract_payloads(detector, candidate)
        if payloads:
            # Cap payload length to prevent oversized-text memory/storage abuse
            safe_payloads = [p[:MAX_DECODED_PAYLOAD_LENGTH] for p in payloads]
            warnings: list[str] = []
            if any(len(p) > MAX_DECODED_PAYLOAD_LENGTH for p in payloads):
                warnings.append(
                    f"A decoded QR payload exceeded {MAX_DECODED_PAYLOAD_LENGTH} characters and was truncated."
                )
            multiple = len(safe_payloads) > 1
            if multiple:
                warnings.append(
                    f"{len(safe_payloads)} different QR codes were detected in this image. "
                    "Inspect each destination carefully before trusting it."
                )
            if blur_score < BLUR_VARIANCE_THRESHOLD:
                warnings.append(
                    "The image appears slightly blurry, though decoding succeeded. "
                    "Double-check the decoded characters carefully."
                )
            return QRDecodeResult(
                payloads=safe_payloads,
                multiple_detected=multiple,
                preprocessing_step=step_name,
                image_width=width,
                image_height=height,
                blur_score=blur_score,
                warnings=warnings,
            )

    # No QR decoded across all preprocessing attempts
    if blur_score < BLUR_VARIANCE_THRESHOLD:
        raise QRDecodeError(
            "qr_unreadable_blurry",
            "No readable QR code found — the image appears blurry or low-detail. "
            "Try taking a sharper, well-lit photo with the QR code filling more of the frame.",
            422,
        )

    raise QRDecodeError(
        "no_qr_found",
        "No QR code was detected in this image. Ensure the full QR code and its quiet border are visible.",
        422,
    )
