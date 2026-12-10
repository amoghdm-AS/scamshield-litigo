"""
ScamShield Detection Engine (Pure Functions)
--------------------------------------------
All scam detection, URL inspection, and UPI QR parsing live here.
This module has NO Streamlit or UI dependencies, making it easy to unit-test
and reuse in other interfaces (CLI, API, WhatsApp bot) in the future.

Design choice (for explainability):
Instead of an opaque ML black box, we use a transparent weighted rule engine.
Each rule returns a machine-readable `reason_key` (not a hardcoded English
string) so `translations.py` can render explanations in English or Kannada.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
import unicodedata
from urllib.parse import parse_qs, urlparse

# ---------------------------------------------------------------------------
# 1. Weighted Scam Rules: (compiled_regex, weight, reason_key)
# ---------------------------------------------------------------------------
# Note on Kannada regexes:
# Python's `\b` word boundary treats Kannada vowel signs / matras (e.g. ಾ, ಿ, ು,
# ೆ, ೈ, ೊ) as non-word characters, so `\b` breaks mid-word in Kannada text.
# Therefore, all Kannada patterns use direct substring matching WITHOUT `\b`,
# while English/Kanglish patterns use `\b` where needed to avoid false hits.

SCAM_RULES: list[tuple[re.Pattern[str], int, str]] = [
    (
        re.compile(
            r"(?:"
            r"\b(?:kyc|re-?kyc|e-?kyc|pan\s*card|pan\s*update|aadhaar|aadhar)\b"
            r"|ಕೆವೈಸಿ|ಪ್ಯಾನ್|ಆಧಾರ್"
            r")",
            re.IGNORECASE,
        ),
        3,
        "rule_kyc_update",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:otp|one[\s-]?time[\s-]?password|cvv|mpin|tpin|upi\s*pin|atm\s*pin|card\s*pin)\b"
            r"|\b(?:share|send|enter|tell|verify)\s+(?:your\s+)?(?:pin|otp|cvv|password)\b"
            r"|ಒಟಿಪಿ|ಸಿವಿವಿ|ಪಿನ್\s*ನಂಬರ್|ಯುಪಿಐ\s*ಪಿನ್|ಪಾಸ್‌ವರ್ಡ್|ಪಾಸ್ವರ್ಡ್"
            r")",
            re.IGNORECASE,
        ),
        4,
        "rule_otp_pin",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:account|bank|upi|sim|card|wallet|service|mobile\s+number|phone\s+number)\s+(?:will\s+be\s+|is\s+|has\s+been\s+|got\s+)?(?:blocked|suspended|deactivated|closed|frozen|terminated|bandh)\b"
            r"|\b(?:sim|account|khata|khate)\s+(?:block|bandh|suspend)\b"
            r"|ಖಾತೆ\s*ಬ್ಲಾಕ್|ಖಾತೆ\s*ಸ್ಥಗಿತ|ಸಿಮ್\s*ಬ್ಲಾಕ್|ಬ್ಲಾಕ್\s*ಆಗ|ಬಂದ್\s*ಆಗ"
            r")",
            re.IGNORECASE,
        ),
        3,
        "rule_account_block",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:urgent|immediately|act\s+now|last\s+chance|final\s+warning|today\s+only|turant|jaldi)\b"
            r"|\bwithin\s+\d+\s*(?:hours?|hrs?|minutes?|mins?)\b"
            r"|\bexpire\s+(?:today|soon)\b"
            r"|ತುರ್ತು|ತಕ್ಷಣ|ಕೊನೆಯ\s*ಅವಕಾಶ|ಇಂದೇ"
            r")",
            re.IGNORECASE,
        ),
        2,
        "rule_urgency",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:lottery|jackpot|lucky\s*draw|kbc\s+winner|prize\s+money|inaam)\b"
            r"|\b(?:congratulations|congrats)\b.*\b(?:won|winner|prize|reward|cashback)\b"
            r"|\b(?:claim|collect)\s+(?:your\s+)?(?:prize|reward|cashback|bonus)\b"
            r"|\bwon\s+(?:rs\.?|inr|₹)?\s*\d[\d,]*"
            r"|ಬಹುಮಾನ|ಲಾಟರಿ|ಗೆದ್ದಿದ್ದೀರಿ|ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್|ಕ್ಯಾಶ್ಬ್ಯಾಕ್"
            r")",
            re.IGNORECASE,
        ),
        3,
        "rule_lottery_prize",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:electricity|power|bescom|mescom|hescom|gescom|cesc|mseb|bijli)\b.*\b(?:disconnect|disconnected|disconnection|cut|unpaid|pending\s+bill|tonight)\b"
            r"|\bpower\s+will\s+be\s+cut\b"
            r"|\bbijli\s+(?:kaat|bandh)\b"
            r"|ವಿದ್ಯುತ್\s*ಕಡಿತ|ಕರೆಂಟ್\s*ಕಟ್|ಬೆಸ್ಕಾಂ|ವಿದ್ಯುತ್\s*ಬಿಲ್"
            r")",
            re.IGNORECASE,
        ),
        4,
        "rule_electricity_disconnect",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:part[\s-]?time|work\s+from\s+home|wfh)\s+(?:job|work|income|earning)\b"
            r"|\bearn\s+(?:rs\.?|inr|₹)?\s*\d[\d,]*\s*(?:daily|per\s+day|weekly|/day)\b"
            r"|\b(?:like\s+and\s+subscribe|simple\s+tasks?)\b.*\b(?:earn|rs\.?|₹|income)\b"
            r"|\bghar\s+baithe\s+(?:kamai|paisa|job)\b"
            r"|ಪಾರ್ಟ್\s*ಟೈಮ್|ಮನೆಯಿಂದಲೇ\s*ಕೆಲಸ|ದಿನಕ್ಕೆ.*ಸಂಪಾದಿಸಿ"
            r")",
            re.IGNORECASE,
        ),
        3,
        "rule_fake_job",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:parcel|package|courier|consignment)\b.*\b(?:held|seized|customs|stopped|fee|charge|clearance)\b"
            r"|\bcustoms\s+(?:duty|fee|clearance|charge)\b"
            r"|\b(?:delivery|redelivery)\s+(?:fee|charge)\b"
            r"|ಪಾರ್ಸೆಲ್|ಕಸ್ಟಮ್ಸ್|ಕೊರಿಯರ್\s*ಶುಲ್ಕ"
            r")",
            re.IGNORECASE,
        ),
        3,
        "rule_parcel_customs",
    ),
    (
        re.compile(
            r"(?:"
            r"\bdigital\s+arrest\b"
            r"|\b(?:cbi|ncb|crime\s+branch|cyber\s+police|mumbai\s+police|delhi\s+police|trai|enforcement\s+directorate)\b.*\b(?:case|warrant|arrest|fir|illegal|drugs|aadhaar|money\s+laundering)\b"
            r"|\barrest\s+warrant\b"
            r"|ಡಿಜಿಟಲ್\s*ಅರೆಸ್ಟ್|ಅರೆಸ್ಟ್\s*ವಾರೆಂಟ್|ಸಿಬಿಐ|ಪೊಲೀಸ್\s*ಕೇಸ್"
            r")",
            re.IGNORECASE,
        ),
        4,
        "rule_digital_arrest",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|screen\s*shar(?:e|ing))\b"
            r"|\b(?:download|install)\s+(?:this\s+|the\s+|a\s+)?(?:app|apk)\b"
            r"|\.apk\b"
            r"|ಎನಿಡೆಸ್ಕ್|ಟೀಮ್‌ವ್ಯೂವರ್|ಟೀಮ್ವ್ಯೂವರ್|ಎಪಿಕೆ|ಆ್ಯಪ್\s*ಇನ್‌ಸ್ಟಾಲ್|ಆ್ಯಪ್\s*ಇನ್ಸ್ಟಾಲ್|ಸ್ಕ್ರೀನ್\s*ಶೇರ್"
            r")",
            re.IGNORECASE,
        ),
        4,
        "rule_remote_apk",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:call(?:ing|ed)?|spoke|phone|sir|madam|officer|manager)\b.*\b(?:bank|sbi|hdfc|icici|police|cbi|trai|courier|fedex|dhl|indiapost)\b"
            r"|\b(?:bank|police|cbi|trai|courier)\b.*\b(?:call(?:ing|ed)?|officer|manager|department)\b"
            r"|ಬ್ಯಾಂಕ್\s*ನಿಂದ|ಪೊಲೀಸ್\s*ಕಡೆಯಿಂದ|ಕೊರಿಯರ್\s*ನಿಂದ|ಅಧಿಕಾರಿ\s*ಕರೆ"
            r")",
            re.IGNORECASE,
        ),
        2,
        "rule_call_impersonation",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:son|daughter|brother|sister|father|mother|friend|relative)\b.*\b(?:trouble|accident|hospital|arrest(?:ed)?|police\s+custody|emergency)\b"
            r"|\b(?:accident|hospital|arrest(?:ed)?)\b.*\b(?:send\s+money|transfer\s+money|need\s+money|pay\s+now)\b"
            r"|ಮಗ.*(?:ಅಪಘಾತ|ಆಸ್ಪತ್ರೆ|ತೊಂದರೆ)|ಮಗಳು.*(?:ಅಪಘಾತ|ಆಸ್ಪತ್ರೆ|ತೊಂದರೆ)|ತುರ್ತು\s*ಹಣ\s*ಕಳುಹಿಸಿ"
            r")",
            re.IGNORECASE,
        ),
        3,
        "rule_call_family_emergency",
    ),
    (
        re.compile(
            r"(?:"
            r"\b(?:scan|use)\s+(?:the\s+|this\s+)?qr(?:\s+code)?\s+(?:to\s+)?(?:receive|get|accept|claim)\b"
            r"|\b(?:enter|type)\s+(?:your\s+)?(?:upi\s*)?pin\s+(?:to\s+)?(?:receive|get|accept)\b"
            r"|\bqr\s+scan\s+maadi\s+hana\b"
            r"|ಹಣ\s*ಪಡೆಯಲು\s*ಕ್ಯೂಆರ್|ಹಣ\s*ಪಡೆಯಲು\s*ಪಿನ್|ಹಣ\s*ಬರಲು\s*ಸ್ಕ್ಯಾನ್"
            r")",
            re.IGNORECASE,
        ),
        4,
        "rule_call_qr_receive",
    ),
]

# ---------------------------------------------------------------------------
# 2. URL Inspection Constants
# ---------------------------------------------------------------------------
URL_EXTRACT_RE = re.compile(
    r"(?:https?://[^\s<>\"']+|www\.[^\s<>\"']+|\b[a-z0-9.-]+\.(?:xyz|top|click|loan|buzz|work|gq|tk|ml|cf|ga|icu|vip|ly|co|in|com)/[^\s<>\"']*)",
    re.IGNORECASE,
)

SHORTENER_DOMAINS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "ow.ly",
    "tiny.cc",
    "shorturl.at",
    "rebrand.ly",
    "lnkd.in",
}

RISKY_TLDS: set[str] = {
    ".xyz",
    ".top",
    ".click",
    ".loan",
    ".buzz",
    ".work",
    ".gq",
    ".tk",
    ".ml",
    ".cf",
    ".ga",
    ".icu",
    ".vip",
    ".club",
    ".site",
    ".online",
}

# Brand keyword -> official domain suffixes allowed for that brand.
BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbi.co", "yonosbi.com"),
    "hdfc": ("hdfcbank.com", "hdfc.com"),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com", "paytmbank.com"),
    "phonepe": ("phonepe.com",),
    "amazon": ("amazon.in", "amazon.com", "amzn.to", "amzn.in"),
    "flipkart": ("flipkart.com", "fkrt.it"),
    "bescom": ("bescom.karnataka.gov.in", "bescom.co.in"),
    "indiapost": ("indiapost.gov.in",),
}


def extract_urls(text: str) -> list[str]:
    """Extract unique URLs from free-form SMS/WhatsApp text, preserving order."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_EXTRACT_RE.findall(text):
        cleaned = match.rstrip(".,!?;:)")
        if cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
    return urls


def _normalize_url(url: str) -> str:
    """Ensure urlparse sees a scheme so hostname extraction works reliably."""
    stripped = url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", stripped):
        return f"http://{stripped}"
    return stripped


def _is_official_domain(host: str, official_domains: tuple[str, ...]) -> bool:
    """Return True if host equals or is a subdomain of any official domain."""
    return any(host == d or host.endswith(f".{d}") for d in official_domains)


def analyze_url(url: str) -> dict[str, Any]:
    """
    Inspect a single URL for common phishing/scam indicators.
    Returns {url, score, reasons} where reasons are translation keys.
    """
    score = 0
    reasons: list[str] = []
    raw_stripped = url.strip()
    has_explicit_http = raw_stripped.lower().startswith("http://")

    parsed = urlparse(_normalize_url(raw_stripped))
    host = (parsed.hostname or "").lower()

    if not host:
        return {"url": url, "score": 0, "reasons": []}

    if has_explicit_http:
        score += 1
        reasons.append("url_plain_http")

    if host in SHORTENER_DOMAINS:
        score += 2
        reasons.append("url_shortener")

    if any(host.endswith(tld) for tld in RISKY_TLDS):
        score += 2
        reasons.append("url_risky_tld")

    try:
        ipaddress.ip_address(host)
        score += 3
        reasons.append("url_raw_ip")
    except ValueError:
        pass

    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if brand in host and not _is_official_domain(host, official_domains):
            score += 4
            reasons.append("url_brand_impersonation")
            break

    return {"url": url, "score": score, "reasons": reasons}


_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\ufeff]")
_MULTI_SPACE_RE = re.compile(r"\s+")


def normalize_text(text: str) -> str:
    """
    Normalize input text before rule matching:
    1. Unicode NFC normalization (canonical composition for Kannada/Indic text).
    2. Strip zero-width characters (U+200B..U+200D, U+FEFF) used to evade filters.
    3. Collapse repeated whitespace into single spaces.
    """
    if not text:
        return ""
    normalized = unicodedata.normalize("NFC", text)
    normalized = _ZERO_WIDTH_RE.sub("", normalized)
    normalized = _MULTI_SPACE_RE.sub(" ", normalized).strip()
    return normalized


def analyze_message(text: str) -> dict[str, Any]:
    """
    Analyze an SMS or WhatsApp message for scam indicators.

    Returns:
        {
            "score": int,
            "verdict": "Likely Scam" | "Suspicious" | "Looks Safe",
            "reasons": list[str],   # machine-readable reason keys
            "urls": list[str],      # extracted URLs
        }
    """
    text = normalize_text(text)
    if not text:
        return {"score": 0, "verdict": "Looks Safe", "reasons": [], "urls": []}

    total_score = 0
    reasons: list[str] = []
    seen_reasons: set[str] = set()

    def _add_reason(key: str) -> None:
        if key not in seen_reasons:
            seen_reasons.add(key)
            reasons.append(key)

    # Standard disclaimer in legitimate bank/app OTP alerts
    has_do_not_share_disclaimer = bool(
        re.search(r"\b(?:do\s+not|don't|never)\s+share\b", text, re.IGNORECASE)
    )

    # Evaluate weighted text rules
    for pattern, weight, reason_key in SCAM_RULES:
        if reason_key == "rule_otp_pin" and has_do_not_share_disclaimer:
            continue
        if pattern.search(text):
            total_score += weight
            _add_reason(reason_key)

    # Extract and evaluate any URLs in the message
    urls = extract_urls(text)
    for url in urls:
        url_result = analyze_url(url)
        total_score += url_result["score"]
        for r in url_result["reasons"]:
            _add_reason(r)

    if total_score >= 6:
        verdict = "Likely Scam"
    elif total_score >= 3:
        verdict = "Suspicious"
    else:
        verdict = "Looks Safe"

    return {
        "score": total_score,
        "verdict": verdict,
        "reasons": reasons,
        "urls": urls,
    }


# ---------------------------------------------------------------------------
# 3. UPI QR Payload Parsing
# ---------------------------------------------------------------------------
# Common merchant prefixes seen in verified Indian business/PSP UPI handles.
MERCHANT_UPI_PREFIXES: tuple[str, ...] = (
    "paytmqr",
    "bharatpe",
    "gpaybusiness",
    "phonepemerchant",
    "merchant",
    "razorpay",
    "cashfree",
    "pine",
    "yespay",
    "q",
)


def _looks_like_personal_upi(pa: str) -> bool:
    """
    Heuristic: a UPI ID looks personal if the local part is a 10-digit mobile
    number or does not start with known merchant/PSP QR prefixes.
    """
    local_part = pa.split("@", 1)[0].strip().lower()
    if not local_part:
        return False
    if any(local_part.startswith(prefix) for prefix in MERCHANT_UPI_PREFIXES):
        return False
    return True


def parse_upi_uri(payload: str, expect_business: bool = False) -> dict[str, Any]:
    """
    Parse a decoded QR code payload.

    If it starts with `upi://`, extract `pa`, `pn`, `am`, `tn` and generate
    warning keys:
      - `upi_missing_pa`: Missing payee UPI ID
      - `upi_missing_name`: Missing payee name
      - `upi_fixed_amount`: Fixed amount embedded in QR
      - `upi_personal_id_for_business`: Shown ONLY when `expect_business=True`
        and the UPI ID appears personal.

    If not a `upi://` URI, run URL checks on the payload so non-UPI QR codes
    (e.g. phishing links) are still flagged.
    """
    cleaned = (payload or "").strip()
    if not cleaned.lower().startswith("upi://"):
        urls = extract_urls(cleaned)
        url_results = [analyze_url(u) for u in urls]
        url_reasons: list[str] = []
        url_score = 0
        for res in url_results:
            url_score += res["score"]
            for r in res["reasons"]:
                if r not in url_reasons:
                    url_reasons.append(r)
        return {
            "is_upi": False,
            "pa": "",
            "pn": "",
            "am": "",
            "tn": "",
            "warnings": url_reasons,
            "urls": urls,
            "url_score": url_score,
            "raw": cleaned,
        }

    parsed = urlparse(cleaned)
    params = parse_qs(parsed.query, keep_blank_values=True)

    def _first(key: str) -> str:
        vals = params.get(key, [""])
        return vals[0].strip() if vals else ""

    pa = _first("pa")
    pn = _first("pn")
    am = _first("am")
    tn = _first("tn")

    warnings: list[str] = []
    if not pa:
        warnings.append("upi_missing_pa")
    if not pn:
        warnings.append("upi_missing_name")
    if am:
        warnings.append("upi_fixed_amount")
    if expect_business and pa and _looks_like_personal_upi(pa):
        warnings.append("upi_personal_id_for_business")

    return {
        "is_upi": True,
        "pa": pa,
        "pn": pn,
        "am": am,
        "tn": tn,
        "warnings": warnings,
        "urls": [],
        "url_score": 0,
        "raw": cleaned,
    }
