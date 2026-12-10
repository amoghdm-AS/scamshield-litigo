"""Unit & integration tests for scamshield.ocr."""

import io
import sys
from pathlib import Path
from unittest.mock import patch

from PIL import Image, ImageDraw
import pytesseract
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ocr


def _make_blank_png_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (200, 100), color="white").save(buf, format="PNG")
    return buf.getvalue()


def _make_text_png_bytes(text: str) -> bytes:
    """Generate a clean high-contrast English text screenshot using PIL."""
    img = Image.new("RGB", (900, 160), color="white")
    draw = ImageDraw.Draw(img)
    draw.text((25, 55), text, fill="black")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def test_extract_text_picks_higher_mean_confidence():
    png_bytes = _make_blank_png_bytes()

    prep_data = {
        "text": ["", "Your", "KYC", "is", "pending"],
        "conf": [-1, 92, 95, 90, 94],
        "block_num": [1, 1, 1, 1, 1],
        "par_num": [1, 1, 1, 1, 1],
        "line_num": [1, 1, 1, 1, 1],
    }
    orig_data = {
        "text": ["", "Your", "KYC", "x"],
        "conf": [-1, 55, 60, 40],
        "block_num": [1, 1, 1, 1],
        "par_num": [1, 1, 1, 1],
        "line_num": [1, 1, 1, 1],
    }

    with (
        patch("ocr._configure_tesseract", return_value="tesseract"),
        patch("ocr.pytesseract.image_to_data", side_effect=[prep_data, orig_data]),
    ):
        result = ocr.extract_text(png_bytes, lang="kan+eng")
        assert result == "Your KYC is pending"


def test_extract_text_missing_tesseract_returns_none():
    png_bytes = _make_blank_png_bytes()
    with patch("ocr._configure_tesseract", return_value=None):
        assert ocr.extract_text(png_bytes) is None

    with (
        patch("ocr._configure_tesseract", return_value="tesseract"),
        patch(
            "ocr.pytesseract.image_to_data",
            side_effect=pytesseract.TesseractNotFoundError(),
        ),
    ):
        assert ocr.extract_text(png_bytes) is None


def test_extract_text_missing_kannada_data_returns_none():
    png_bytes = _make_blank_png_bytes()
    with (
        patch("ocr._configure_tesseract", return_value="tesseract"),
        patch(
            "ocr.pytesseract.image_to_data",
            side_effect=pytesseract.TesseractError(1, "Error opening data file kan.traineddata"),
        ),
    ):
        assert ocr.extract_text(png_bytes, lang="kan+eng") is None


def test_extract_text_empty_result_returns_none():
    png_bytes = _make_blank_png_bytes()
    empty_data = {
        "text": ["", "   "],
        "conf": [-1, -1],
        "block_num": [1, 1],
        "par_num": [1, 1],
        "line_num": [1, 1],
    }
    with (
        patch("ocr._configure_tesseract", return_value="tesseract"),
        patch("ocr.pytesseract.image_to_data", return_value=empty_data),
    ):
        assert ocr.extract_text(png_bytes) is None


def test_is_available_handles_missing_and_present():
    with patch("ocr._configure_tesseract", return_value=None):
        status = ocr.is_available()
        assert status["available"] is False
        assert status["has_eng"] is False
        assert status["has_kan"] is False

    with (
        patch("ocr._configure_tesseract", return_value="tesseract"),
        patch("ocr.pytesseract.get_languages", return_value=["eng", "kan", "osd"]),
    ):
        status = ocr.is_available()
        assert status["available"] is True
        assert status["has_eng"] is True
        assert status["has_kan"] is True


@pytest.mark.skipif(
    not ocr.is_available()["available"],
    reason="Tesseract is not installed on this machine",
)
def test_real_tesseract_ocr_on_generated_image():
    img_bytes = _make_text_png_bytes("URGENT: Your SBI KYC is pending")
    text = ocr.extract_text(img_bytes, lang="eng")
    assert text is not None
    assert "SBI" in text.upper() or "KYC" in text.upper()
