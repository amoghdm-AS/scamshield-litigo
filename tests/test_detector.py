"""Unit tests for scamshield.detector."""

import sys
from pathlib import Path

# Allow running pytest from repo root or scamshield/ directory
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detector import analyze_message, analyze_url, normalize_text, parse_upi_uri


# ---------------------------------------------------------------------------
# 1. Message Rule Category Tests (English & Kanglish)
# ---------------------------------------------------------------------------
def test_rule_kyc_update():
    res = analyze_message("Dear customer, your PAN card KYC update is pending.")
    assert "rule_kyc_update" in res["reasons"]
    assert res["score"] >= 3


def test_rule_otp_pin():
    res = analyze_message("Please share your OTP and UPI PIN to verify.")
    assert "rule_otp_pin" in res["reasons"]
    assert res["score"] >= 4


def test_rule_account_block():
    res = analyze_message("Your SBI bank account will be blocked today.")
    assert "rule_account_block" in res["reasons"]


def test_rule_urgency():
    res = analyze_message("Act now! This offer will expire today within 2 hours.")
    assert "rule_urgency" in res["reasons"]


def test_rule_lottery_prize():
    res = analyze_message("Congratulations! You won Rs 25,0000 in KBC lucky draw.")
    assert "rule_lottery_prize" in res["reasons"]


def test_rule_electricity_disconnect():
    res = analyze_message(
        "BESCOM alert: Your electricity power will be disconnected tonight due to unpaid bill."
    )
    assert "rule_electricity_disconnect" in res["reasons"]


def test_rule_fake_job():
    res = analyze_message("Part time job! Earn Rs 3000 daily from home by simple tasks.")
    assert "rule_fake_job" in res["reasons"]


def test_rule_parcel_customs():
    res = analyze_message("Your IndiaPost parcel is held at customs. Pay delivery fee.")
    assert "rule_parcel_customs" in res["reasons"]


def test_rule_digital_arrest():
    res = analyze_message(
        "This is CBI crime branch. You are under digital arrest for money laundering."
    )
    assert "rule_digital_arrest" in res["reasons"]


def test_rule_remote_apk():
    res = analyze_message("Download AnyDesk and install support.apk immediately.")
    assert "rule_remote_apk" in res["reasons"]


# ---------------------------------------------------------------------------
# 2. Kannada Script Tests (verifying substring matching works with vowel signs)
# ---------------------------------------------------------------------------
def test_kannada_kyc_and_block_and_urgency():
    msg = "ತುರ್ತು ಸೂಚನೆ: ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗಲಿದೆ. ತಕ್ಷಣ ಕೆವೈಸಿ ಅಪ್ಡೇಟ್ ಮಾಡಿ."
    res = analyze_message(msg)
    assert "rule_urgency" in res["reasons"]
    assert "rule_account_block" in res["reasons"]
    assert "rule_kyc_update" in res["reasons"]
    assert res["verdict"] == "Likely Scam"


def test_kannada_otp_and_lottery():
    msg = "ಅಭಿನಂದನೆಗಳು! ನೀವು ಬಹುಮಾನ ಗೆದ್ದಿದ್ದೀರಿ. ದಯವಿಟ್ಟು ನಿಮ್ಮ ಒಟಿಪಿ ಹಂಚಿಕೊಳ್ಳಿ."
    res = analyze_message(msg)
    assert "rule_lottery_prize" in res["reasons"]
    assert "rule_otp_pin" in res["reasons"]
    assert res["verdict"] == "Likely Scam"


def test_kannada_electricity_and_digital_arrest():
    elec = analyze_message("ಬೆಸ್ಕಾಂ ವಿದ್ಯುತ್ ಬಿಲ್ ಬಾಕಿ ಇದೆ, ಇಂದೇ ವಿದ್ಯುತ್ ಕಡಿತ ಆಗಲಿದೆ.")
    assert "rule_electricity_disconnect" in elec["reasons"]

    arrest = analyze_message("ಸಿಬಿಐ ಅಧಿಕಾರಿ: ನಿಮ್ಮ ಮೇಲೆ ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ವಾರೆಂಟ್ ಇದೆ.")
    assert "rule_digital_arrest" in arrest["reasons"]


def test_kannada_remote_and_parcel_and_job():
    assert "rule_remote_apk" in analyze_message("ದಯವಿಟ್ಟು ಎನಿಡೆಸ್ಕ್ ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಿ.")["reasons"]
    assert "rule_parcel_customs" in analyze_message("ನಿಮ್ಮ ಪಾರ್ಸೆಲ್ ಕಸ್ಟಮ್ಸ್ ನಲ್ಲಿ ತಡೆಹಿಡಿಯಲಾಗಿದೆ.")["reasons"]
    assert "rule_fake_job" in analyze_message("ಮನೆಯಿಂದಲೇ ಕೆಲಸ ಪಾರ್ಟ್ ಟೈಮ್ ಮಾಡಿ ದಿನಕ್ಕೆ 2000 ಸಂಪಾದಿಸಿ.")["reasons"]


# ---------------------------------------------------------------------------
# 3. Safe Messages & Threshold Boundaries
# ---------------------------------------------------------------------------
def test_safe_messages():
    safe_msgs = [
        "",
        "Hi Amma, reached hostel safely. Will call at 8pm.",
        "Your Amazon order #12345 has been delivered. Track at https://www.amazon.in/orders",
        "Your OTP for Amazon login is 482910. Do not share this with anyone. - Amazon",
        "My Bangalore pincode is 560001, please send the courier.",
    ]
    for msg in safe_msgs:
        res = analyze_message(msg)
        assert res["verdict"] == "Looks Safe", f"False positive on: {msg} -> {res}"


def test_verdict_thresholds():
    # Urgency alone = weight 2 -> Looks Safe (< 3)
    low = analyze_message("Please reply urgent.")
    assert low["score"] == 2
    assert low["verdict"] == "Looks Safe"

    # KYC alone = weight 3 -> Suspicious (>= 3, < 6)
    med = analyze_message("Please complete your KYC.")
    assert med["score"] == 3
    assert med["verdict"] == "Suspicious"

    # KYC (3) + Account block (3) = 6 -> Likely Scam (>= 6)
    high = analyze_message("Your account will be blocked. Complete KYC.")
    assert high["score"] >= 6
    assert high["verdict"] == "Likely Scam"


# ---------------------------------------------------------------------------
# 4. URL Checks
# ---------------------------------------------------------------------------
def test_url_shortener_and_plain_http():
    res = analyze_url("http://bit.ly/free-cash")
    assert "url_plain_http" in res["reasons"]
    assert "url_shortener" in res["reasons"]


def test_url_risky_tld_and_brand_impersonation():
    res = analyze_url("https://sbi-kyc-update.xyz/login")
    assert "url_risky_tld" in res["reasons"]
    assert "url_brand_impersonation" in res["reasons"]


def test_url_raw_ip():
    res = analyze_url("http://192.168.1.45/verify")
    assert "url_raw_ip" in res["reasons"]
    assert "url_plain_http" in res["reasons"]


def test_url_official_domain_not_flagged_as_impersonation():
    res = analyze_url("https://onlinesbi.sbi/personal")
    assert "url_brand_impersonation" not in res["reasons"]
    assert res["score"] == 0


# ---------------------------------------------------------------------------
# 5. UPI QR Parsing
# ---------------------------------------------------------------------------
def test_upi_parse_complete_merchant():
    uri = "upi://pay?pa=paytmqr28100505@paytm&pn=Sri%20Lakshmi%20Stores&tn=Groceries"
    res = parse_upi_uri(uri, expect_business=True)
    assert res["is_upi"] is True
    assert res["pa"] == "paytmqr28100505@paytm"
    assert res["pn"] == "Sri Lakshmi Stores"
    assert res["am"] == ""
    assert res["tn"] == "Groceries"
    assert res["warnings"] == []


def test_upi_warnings_missing_name_and_fixed_amount():
    uri = "upi://pay?pa=9876543210@ybl&am=5000&tn=Refund"
    res = parse_upi_uri(uri, expect_business=False)
    assert "upi_missing_name" in res["warnings"]
    assert "upi_fixed_amount" in res["warnings"]
    assert "upi_personal_id_for_business" not in res["warnings"]


def test_upi_personal_id_warning_only_when_expect_business_checked():
    uri = "upi://pay?pa=ramesh.kumar@okaxis&pn=Ramesh%20Shop"
    res_personal = parse_upi_uri(uri, expect_business=False)
    assert "upi_personal_id_for_business" not in res_personal["warnings"]

    res_business = parse_upi_uri(uri, expect_business=True)
    assert "upi_personal_id_for_business" in res_business["warnings"]


def test_non_upi_qr_runs_url_checks():
    res = parse_upi_uri("http://hdfc-verify-kyc.top/claim")
    assert res["is_upi"] is False
    assert "url_plain_http" in res["warnings"]
    assert "url_risky_tld" in res["warnings"]
    assert "url_brand_impersonation" in res["warnings"]


# ---------------------------------------------------------------------------
# 6. Call-Scam Rules (English, Kanglish, Kannada) & Innocent Mentions
# ---------------------------------------------------------------------------
def test_call_impersonation_alone_stays_safe():
    # Weight 2 alone must remain "Looks Safe" (< 3)
    res1 = analyze_message("I went to the bank today and spoke to the manager.")
    assert res1["verdict"] == "Looks Safe"

    res2 = analyze_message("Police came to our street for a function.")
    assert res2["verdict"] == "Looks Safe"


def test_call_impersonation_combined_with_otp_is_scam():
    res = analyze_message("Someone called from SBI bank and asked me to share my OTP.")
    assert "rule_call_impersonation" in res["reasons"]
    assert "rule_otp_pin" in res["reasons"]
    assert res["verdict"] == "Likely Scam"


def test_call_family_emergency_english_and_kannada():
    en = analyze_message("Caller said your son is in an accident in hospital, send money urgently.")
    assert "rule_call_family_emergency" in en["reasons"]
    assert en["verdict"] in {"Suspicious", "Likely Scam"}

    kn = analyze_message("ನಿಮ್ಮ ಮಗ ಅಪಘಾತ ಆಗಿದೆ, ಆಸ್ಪತ್ರೆಗೆ ತುರ್ತು ಹಣ ಕಳುಹಿಸಿ.")
    assert "rule_call_family_emergency" in kn["reasons"]


def test_call_qr_receive_money_english_kanglish_kannada():
    en = analyze_message("Buyer told me to scan QR code to receive Rs 5000.")
    assert "rule_call_qr_receive" in en["reasons"]
    assert en["verdict"] in {"Suspicious", "Likely Scam"}

    kanglish = analyze_message("OLX buyer said qr scan maadi hana barutte, enter UPI pin to receive.")
    assert "rule_call_qr_receive" in kanglish["reasons"]

    kn = analyze_message("ಹಣ ಪಡೆಯಲು ಕ್ಯೂಆರ್ ಸ್ಕ್ಯಾನ್ ಮಾಡಿ ಎಂದು ಹೇಳಿದರು.")
    assert "rule_call_qr_receive" in kn["reasons"]


def test_call_impersonation_kannada():
    kn = analyze_message("ಬ್ಯಾಂಕ್ ನಿಂದ ಕರೆ ಬಂದಿದೆ ಎಂದು ಹೇಳಿ ಒಟಿಪಿ ಕೇಳಿದರು.")
    assert "rule_call_impersonation" in kn["reasons"]
    assert "rule_otp_pin" in kn["reasons"]
    assert kn["verdict"] == "Likely Scam"


def test_normalize_text_and_zero_width_kannada():
    # Zero-width characters inserted inside Kannada & English keywords
    obfuscated = "  ನಿಮ್ಮ   ಕೆ\u200bವೈ\u200cಸಿ  ಮತ್ತು  ಒ\u200dಟಿ\ufeffಪಿ   ಕಳುಹಿಸಿ  "
    cleaned = normalize_text(obfuscated)
    assert cleaned == "ನಿಮ್ಮ ಕೆವೈಸಿ ಮತ್ತು ಒಟಿಪಿ ಕಳುಹಿಸಿ"

    res = analyze_message(obfuscated)
    assert "rule_kyc_update" in res["reasons"]
    assert "rule_otp_pin" in res["reasons"]
    assert res["verdict"] == "Likely Scam"
