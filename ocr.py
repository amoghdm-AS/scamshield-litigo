"""
ScamShield Local OCR Module (Kannada + English)
-----------------------------------------------
Pure Python module with NO Streamlit imports.
Extracts text from uploaded WhatsApp/SMS screenshots using Tesseract OCR
(`kan+eng`) so elderly and non-literate users do not need to copy-paste.

Preprocessing:
- Converts image to grayscale
- Upscales 2x if small (< 1000px) so thin Kannada strokes are clearer
- Applies adaptive thresholding to handle dark/light WhatsApp themes
Runs OCR on both the preprocessed and original images and selects the result
with the higher mean word confidence from `pytesseract.image_to_data`.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
from typing import Any

import cv2
import numpy as np
import pytesseract

DEFAULT_WINDOWS_TESSERACT = Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe")


def _configure_tesseract() -> str | None:
    """
    Locate the Tesseract binary in priority order:
    1. TESSERACT_CMD environment variable
    2. System PATH (shutil.which)
    3. Default Windows install path
    """
    env_cmd = os.getenv("TESSERACT_CMD", "").strip()
    if env_cmd:
        pytesseract.pytesseract.tesseract_cmd = env_cmd
        return env_cmd

    path_cmd = shutil.which("tesseract")
    if path_cmd:
        pytesseract.pytesseract.tesseract_cmd = path_cmd
        return path_cmd

    if DEFAULT_WINDOWS_TESSERACT.exists():
        cmd = str(DEFAULT_WINDOWS_TESSERACT)
        pytesseract.pytesseract.tesseract_cmd = cmd
        return cmd

    return None


def is_available() -> dict[str, Any]:
    """
    Check whether Tesseract and required languages (`kan`, `eng`) are available.
    Never raises.
    """
    cmd = _configure_tesseract()
    if not cmd:
        return {
            "available": False,
            "languages": [],
            "has_eng": False,
            "has_kan": False,
        }

    try:
        langs = pytesseract.get_languages(config="")
        return {
            "available": True,
            "languages": langs,
            "has_eng": "eng" in langs,
            "has_kan": "kan" in langs,
        }
    except Exception:
        return {
            "available": False,
            "languages": [],
            "has_eng": False,
            "has_kan": False,
        }


def _preprocess_for_ocr(bgr_image: np.ndarray) -> np.ndarray:
    """Grayscale -> 2x upscale if small -> adaptive threshold."""
    gray = cv2.cvtColor(bgr_image, cv2.COLOR_BGR2GRAY)
    height, width = gray.shape[:2]
    if height < 1000 or width < 1000:
        gray = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
    return cv2.adaptiveThreshold(
        gray,
        255,
        cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
        cv2.THRESH_BINARY,
        31,
        11,
    )


def _ocr_with_confidence(image: np.ndarray, lang: str) -> tuple[str, float]:
    """
    Run `pytesseract.image_to_data` and return `(extracted_text, mean_conf)`.
    Ignores `-1` confidence entries (layout/non-word rows).
    """
    data = pytesseract.image_to_data(
        image, lang=lang, output_type=pytesseract.Output.DICT
    )
    texts = data.get("text", [])
    confs = data.get("conf", [])
    blocks = data.get("block_num", [0] * len(texts))
    pars = data.get("par_num", [0] * len(texts))
    lines = data.get("line_num", [0] * len(texts))

    valid_confs: list[float] = []
    line_words: dict[tuple[int, int, int], list[str]] = {}

    for idx, raw_word in enumerate(texts):
        word = (raw_word or "").strip()
        try:
            conf_val = float(confs[idx])
        except (IndexError, ValueError, TypeError):
            conf_val = -1.0

        if word:
            key = (
                int(blocks[idx]) if idx < len(blocks) else 0,
                int(pars[idx]) if idx < len(pars) else 0,
                int(lines[idx]) if idx < len(lines) else 0,
            )
            line_words.setdefault(key, []).append(word)
            if conf_val >= 0:
                valid_confs.append(conf_val)

    reconstructed = "\n".join(" ".join(words) for words in line_words.values()).strip()
    if not reconstructed or not valid_confs:
        return reconstructed, -1.0

    mean_conf = sum(valid_confs) / len(valid_confs)
    return reconstructed, mean_conf


def extract_text(image_bytes: bytes, lang: str = "kan+eng") -> str | None:
    """
    Extract text from raw image bytes using Tesseract OCR.

    Tries both preprocessed and original images and returns the result with
    higher mean word confidence. Returns `None` (never raises) if Tesseract is
    missing, Kannada data is missing, or no text is recognized.
    """
    if not image_bytes:
        return None

    if not _configure_tesseract():
        return None

    try:
        arr = np.frombuffer(image_bytes, dtype=np.uint8)
        bgr = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if bgr is None:
            return None

        preprocessed = _preprocess_for_ocr(bgr)
        original_rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)

        prep_text, prep_conf = _ocr_with_confidence(preprocessed, lang)
        orig_text, orig_conf = _ocr_with_confidence(original_rgb, lang)

        candidates = [
            (prep_text, prep_conf),
            (orig_text, orig_conf),
        ]
        non_empty = [(txt, conf) for txt, conf in candidates if txt]
        if not non_empty:
            return None

        best_text, _ = max(non_empty, key=lambda item: item[1])
        return best_text
    except (pytesseract.TesseractNotFoundError, pytesseract.TesseractError):
        return None
    except Exception:
        return None
