"""
Bilingual UI & Explanation Strings (English + Kannada)
------------------------------------------------------
Every piece of user-facing text in `app.py` and every `reason_key` returned by
`detector.py` is translated here. Keeping strings centralized makes it easy
to add more Indian languages (Hindi, Tamil, Telugu) later.
"""

from __future__ import annotations

TRANSLATIONS: dict[str, dict] = {
    "en": {
        "app_title": "ScamShield",
        "app_subtitle": "Check suspicious phone calls, SMS/WhatsApp messages, and UPI QR codes before you click or pay.",
        "privacy_notice": (
            "Privacy: Audio is sent to Google for transcription and speech generation. "
            "Screenshot OCR runs locally on the server in memory. "
            "ScamShield never stores or logs your audio, transcripts, screenshots, messages, QR photos, or complaint details."
        ),
        "language_label": "Language / ಭಾಷೆ",
        "vt_status_on": "VirusTotal URL check: Active",
        "vt_status_off": "VirusTotal URL check: Offline mode (no API key)",
        "listen_instructions_btn": "🔊 Listen to Instructions",
        "listen_verdict_btn": "🔊 Listen to Verdict",
        "listen_message_btn": "🔊 Read Message Aloud",
        "listen_qr_btn": "🔊 Read QR Details Aloud",
        "tts_unavailable": "Voice playback is unavailable right now (no internet or speech service unreachable). You can still read the result above.",
        "tabs": {
            "call": "📞 1. Describe a Call",
            "message": "💬 2. Check a Message",
            "qr": "📷 3. Verify UPI QR Code",
            "help": "🆘 4. I Got Scammed",
        },
        "call_tab": {
            "header": "Tell Us About a Suspicious Phone Call",
            "instructions": (
                "Tap the microphone button and tell us what the caller said, or type it below. "
                "For example, say if they asked for an OTP, claimed to be from a bank or police, or asked you to scan a QR code."
            ),
            "mic_label": "🎤 Tap to record what the caller said:",
            "transcribing": "Listening and converting speech to text...",
            "mic_retry": "Could not hear clearly or speech service is unavailable. Please try recording again or type below.",
            "transcript_label": "What we heard (you can edit this text if needed):",
            "transcript_placeholder": "Example: Someone called saying they are from SBI bank and asked for my OTP...",
            "analyze_btn": "🔍 Check This Call",
            "empty_warning": "Please record or type what the caller said first.",
        },
        "message_tab": {
            "header": "Check an SMS or WhatsApp Message",
            "instructions": (
                "Copy and paste the SMS or WhatsApp message into the box below, then tap Check Message. "
                "We will tell you if it looks like a scam and explain why."
            ),
            "input_label": "Paste the suspicious message here (or upload a screenshot above):",
            "input_placeholder": "Example: Dear customer, your SBI KYC is pending. Click http://bit.ly/sbi-kyc...",
            "screenshot_label": "📷 Upload screenshot (WhatsApp / SMS)",
            "ocr_running": "Reading text from screenshot...",
            "ocr_failed": "Could not read text from this screenshot. Please type or paste the message below.",
            "ocr_unavailable": "Screenshot reading (OCR) is not available on this server right now. You can still paste or type the message below.",
            "check_btn": "🔍 Check Message",
            "empty_warning": "Please paste a message first.",
            "score_label": "Risk Score",
            "reasons_header": "Why we flagged this:",
            "no_reasons": "No common scam patterns or risky links were found. Still be careful if a stranger asks for money or OTP.",
            "urls_header": "Links found in this message:",
            "vt_flagged": "VirusTotal: {flagged} out of {total} security engines flagged this link.",
            "vt_clean": "VirusTotal: 0 out of {total} security engines flagged this link.",
            "vt_unavailable": "VirusTotal: Not checked (offline or link not yet scanned).",
        },
        "verdicts": {
            "Likely Scam": "LIKELY SCAM — Do NOT click links, share OTP, or pay!",
            "Suspicious": "SUSPICIOUS — Verify with the official bank or company before acting.",
            "Looks Safe": "LOOKS SAFE — No obvious scam signs detected.",
        },
        "reasons": {
            "rule_kyc_update": "Mentions KYC, PAN, or Aadhaar update — banks never ask you to update KYC via random SMS links.",
            "rule_otp_pin": "Asks for OTP, PIN, CVV, or password — never share these with anyone, including bank staff.",
            "rule_account_block": "Threatens that your bank account, UPI, or SIM card will be blocked or suspended.",
            "rule_urgency": "Uses high urgency ('urgent', 'immediately', 'within hours') to rush you into a mistake.",
            "rule_lottery_prize": "Promises a lottery, prize, lucky draw, or big cashback you never entered.",
            "rule_electricity_disconnect": "Threatens urgent electricity or BESCOM disconnection — a classic utility scam.",
            "rule_fake_job": "Offers easy part-time or work-from-home income for simple tasks.",
            "rule_parcel_customs": "Claims a parcel or courier is stuck at customs and asks for a fee.",
            "rule_digital_arrest": "Claims police, CBI, or ED action or 'digital arrest' — Indian police never arrest anyone over video call.",
            "rule_remote_apk": "Asks you to install AnyDesk, TeamViewer, screen-sharing, or an APK file — this lets scammers control your phone.",
            "rule_call_impersonation": "Caller claims to be from a bank, police, or courier company — verify by calling the official number yourself.",
            "rule_call_family_emergency": "Claims a family member is in an accident, hospital, or trouble and asks for urgent money — call your family member directly first.",
            "rule_call_qr_receive": "Asks you to scan a QR code or enter your UPI PIN to receive money — you NEVER need a PIN or QR scan to receive money.",
            "url_plain_http": "Uses an unencrypted http link instead of secure https.",
            "url_shortener": "Uses a shortened link (like bit.ly or tinyurl) that hides the real destination website.",
            "url_risky_tld": "Uses a high-risk domain ending (.xyz, .top, .click, etc.) commonly used in scams.",
            "url_raw_ip": "Uses a raw IP address instead of a proper website name.",
            "url_brand_impersonation": "Pretends to be a known bank or brand (like SBI, HDFC, Paytm, Amazon, BESCOM) on a fake website.",
            "upi_missing_pa": "QR code is missing a valid UPI ID.",
            "upi_missing_name": "Payee name is missing from the QR code — verify who you are paying before entering your PIN.",
            "upi_fixed_amount": "A fixed payment amount is embedded in this QR code. Double-check the amount before approving.",
            "upi_personal_id_for_business": "This looks like a personal UPI ID, not a registered shop or business QR. Confirm with the shopkeeper.",
        },
        "qr_tab": {
            "header": "Verify a UPI QR Code Before Paying",
            "instructions": (
                "Upload a photo or screenshot of the QR code before you pay. "
                "If you are paying a shop, tick the shop checkbox so we can warn you if it looks like a personal account."
            ),
            "upload_label": "Upload a photo or screenshot of the QR code",
            "business_checkbox": "I'm paying a shop/business",
            "decode_error": "Could not read a QR code from this image. Try taking a clearer, closer photo with good lighting.",
            "upi_detected": "UPI Payment QR Detected",
            "non_upi_detected": "This is NOT a UPI payment QR code (it contains text or a website link).",
            "pa_label": "UPI ID (pa)",
            "pn_label": "Payee Name (pn)",
            "am_label": "Embedded Amount (am)",
            "tn_label": "Note (tn)",
            "not_provided": "(Not provided)",
            "warnings_header": "Safety Warnings:",
            "no_warnings": "No QR safety warnings found. Always confirm the payee name shown in your UPI app.",
            "raw_label": "Raw QR Content:",
            "spoken_upi_template": "This QR pays {pn}, UPI ID {pa}{amount_part}.",
            "spoken_amount_part": ", amount {am} rupees",
            "spoken_unknown_name": "an unknown payee",
            "spoken_non_upi_link": "This QR code is not a UPI payment. It opens a website link.",
            "spoken_non_upi_text": "This QR code is not a UPI payment. It contains plain text.",
        },
        "help_tab": {
            "header": "I Got Scammed — What To Do Right Now",
            "instructions": (
                "If you just lost money to a scammer, act in the first 2 hours. "
                "Call 1930 immediately, report on cybercrime.gov.in, and call your bank to block your card and UPI."
            ),
            "steps_header": "Follow these steps immediately (the first 2 hours are critical):",
            "steps": [
                "1. Call **1930** (National Cyber Crime Helpline) immediately — quick reporting can freeze the scammer's bank account.",
                "2. File a complaint online at **https://cybercrime.gov.in**.",
                "3. Call your bank's official helpline (from the back of your card) to block your debit/credit card and UPI.",
                "4. Change your banking, UPI, and email passwords from a safe device.",
                "5. Uninstall any app the scammer asked you to download (such as AnyDesk, TeamViewer, or any .apk file).",
                "6. Save all evidence: screenshots of messages, caller phone numbers, UPI IDs, and transaction UTR numbers.",
            ],
            "form_header": "Generate a Complaint Summary (for 1930 / cybercrime.gov.in)",
            "name_label": "Your Name",
            "datetime_label": "Date & Time of Incident",
            "amount_label": "Amount Lost (₹)",
            "utr_label": "Transaction ID / UTR Number",
            "desc_label": "What happened? (short description)",
            "generate_btn": "📝 Generate Summary",
            "summary_header": "Copyable Complaint Summary:",
            "summary_template": (
                "CYBERCRIME COMPLAINT SUMMARY\n"
                "----------------------------\n"
                "Complainant Name: {name}\n"
                "Date & Time: {datetime}\n"
                "Amount Lost: Rs. {amount}\n"
                "Transaction ID / UTR: {utr}\n"
                "Incident Details: {desc}\n\n"
                "Reported via 1930 / cybercrime.gov.in"
            ),
        },
    },
    "kn": {
        "app_title": "ಸ್ಕ್ಯಾಮ್‌ಶೀಲ್ಡ್ (ScamShield)",
        "app_subtitle": "ಯಾವುದೇ ಲಿಂಕ್ ಒತ್ತುವ ಮೊದಲು, ಕರೆ ನಂಬುವ ಮೊದಲು ಅಥವಾ ಹಣ ಪಾವತಿಸುವ ಮೊದಲು ಪರಿಶೀಲಿಸಿ.",
        "privacy_notice": (
            "ಗೌಪ್ಯತೆ: ಧ್ವನಿಯನ್ನು ಪಠ್ಯಕ್ಕೆ ಮತ್ತು ಪಠ್ಯವನ್ನು ಧ್ವನಿಗೆ ಪರಿವರ್ತಿಸಲು Google ಗೆ ಕಳುಹಿಸಲಾಗುತ್ತದೆ. "
            "ಸ್ಕ್ರೀನ್‌ಶಾಟ್ OCR ಸರ್ವರ್‌ನಲ್ಲೇ ಸ್ಥಳೀಯವಾಗಿ ನಡೆಯುತ್ತದೆ ಮತ್ತು ಎಲ್ಲಿಯೂ ಉಳಿಸಲಾಗುವುದಿಲ್ಲ. "
            "ScamShield ನಿಮ್ಮ ಧ್ವನಿ, ಸಂದೇಶಗಳು, ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ಗಳು, QR ಫೋಟೋಗಳು ಅಥವಾ ದೂರು ವಿವರಗಳನ್ನು ಉಳಿಸುವುದಿಲ್ಲ."
        ),
        "language_label": "ಭಾಷೆ / Language",
        "vt_status_on": "VirusTotal ಲಿಂಕ್ ತಪಾಸಣೆ: ಸಕ್ರಿಯವಾಗಿದೆ",
        "vt_status_off": "VirusTotal ಲಿಂಕ್ ತಪಾಸಣೆ: ಆಫ್‌ಲೈನ್ ಮೋಡ್ (API ಕೀ ಇಲ್ಲ)",
        "listen_instructions_btn": "🔊 ಸೂಚನೆಗಳನ್ನು ಕೇಳಿ",
        "listen_verdict_btn": "🔊 ಫಲಿತಾಂಶವನ್ನು ಕೇಳಿ",
        "listen_message_btn": "🔊 ಸಂದೇಶವನ್ನು ಓದಿ ಕೇಳಿ",
        "listen_qr_btn": "🔊 QR ವಿವರಗಳನ್ನು ಕೇಳಿ",
        "tts_unavailable": "ಧ್ವನಿ ಸೇವೆ ಈಗ ಲಭ್ಯವಿಲ್ಲ (ಇಂಟರ್ನೆಟ್ ಇಲ್ಲದಿರಬಹುದು). ನೀವು ಮೇಲಿನ ಮಾಹಿತಿಯನ್ನು ಓದಬಹುದು.",
        "tabs": {
            "call": "📞 1. ಕರೆಯ ಬಗ್ಗೆ ತಿಳಿಸಿ",
            "message": "💬 2. ಸಂದೇಶ ಪರಿಶೀಲಿಸಿ",
            "qr": "📷 3. UPI QR ಕೋಡ್ ಪರಿಶೀಲಿಸಿ",
            "help": "🆘 4. ನನಗೆ ಮೋಸವಾಗಿದೆ",
        },
        "call_tab": {
            "header": "ಅನುಮಾನಾಸ್ಪದ ಫೋನ್ ಕರೆಯ ಬಗ್ಗೆ ತಿಳಿಸಿ",
            "instructions": (
                "ಮೈಕ್ ಬಟನ್ ಒತ್ತಿ ಕರೆ ಮಾಡಿದವರು ಏನು ಹೇಳಿದರು ಎಂದು ಮಾತನಾಡಿ, ಅಥವಾ ಕೆಳಗೆ ಟೈಪ್ ಮಾಡಿ. "
                "ಉದಾಹರಣೆಗೆ ಅವರು ಒಟಿಪಿ ಕೇಳಿದರೇ, ಬ್ಯಾಂಕ್ ಅಥವಾ ಪೊಲೀಸ್ ಎಂದು ಹೇಳಿದರೇ ತಿಳಿಸಿ."
            ),
            "mic_label": "🎤 ಕರೆ ಮಾಡಿದವರು ಹೇಳಿದ್ದನ್ನು ರೆಕಾರ್ಡ್ ಮಾಡಿ:",
            "transcribing": "ಧ್ವನಿಯನ್ನು ಪಠ್ಯಕ್ಕೆ ಬದಲಾಯಿಸಲಾಗುತ್ತಿದೆ...",
            "mic_retry": "ಸ್ಪಷ್ಟವಾಗಿ ಕೇಳಿಸಲಿಲ್ಲ ಅಥವಾ ಧ್ವನಿ ಸೇವೆ ಲಭ್ಯವಿಲ್ಲ. ದಯವಿಟ್ಟು ಮತ್ತೆ ಪ್ರಯತ್ನಿಸಿ ಅಥವಾ ಕೆಳಗೆ ಟೈಪ್ ಮಾಡಿ.",
            "transcript_label": "ನಮಗೆ ಕೇಳಿಸಿದ ಪಠ್ಯ (ತಪ್ಪಿದ್ದರೆ ನೀವೇ ಸರಿಪಡಿಸಬಹುದು):",
            "transcript_placeholder": "ಉದಾಹರಣೆ: ಬ್ಯಾಂಕ್ ನಿಂದ ಕರೆ ಮಾಡಿದ್ದೇವೆ ಎಂದು ಹೇಳಿ ಒಟಿಪಿ ಕೇಳಿದರು...",
            "analyze_btn": "🔍 ಕರೆ ಪರಿಶೀಲಿಸಿ",
            "empty_warning": "ದಯವಿಟ್ಟು ಮೊದಲು ಕರೆಯ ವಿವರವನ್ನು ರೆಕಾರ್ಡ್ ಮಾಡಿ ಅಥವಾ ಟೈಪ್ ಮಾಡಿ.",
        },
        "message_tab": {
            "header": "SMS ಅಥವಾ WhatsApp ಸಂದೇಶವನ್ನು ಪರಿಶೀಲಿಸಿ",
            "instructions": (
                "ಅನುಮಾನಾಸ್ಪದ SMS ಅಥವಾ WhatsApp ಸಂದೇಶವನ್ನು ಕೆಳಗಿನ ಬಾಕ್ಸ್‌ನಲ್ಲಿ ಪೇಸ್ಟ್ ಮಾಡಿ, "
                "ನಂತರ ಸಂದೇಶ ಪರಿಶೀಲಿಸಿ ಬಟನ್ ಒತ್ತಿ."
            ),
            "input_label": "ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶವನ್ನು ಇಲ್ಲಿ ಪೇಸ್ಟ್ ಮಾಡಿ (ಅಥವಾ ಮೇಲೆ ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ):",
            "input_placeholder": "ಉದಾಹರಣೆ: ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಬ್ಲಾಕ್ ಆಗಲಿದೆ. ತಕ್ಷಣ ಕೆವೈಸಿ ಅಪ್ಡೇಟ್ ಮಾಡಿ...",
            "screenshot_label": "📷 ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ (WhatsApp / SMS)",
            "ocr_running": "ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ನಿಂದ ಪಠ್ಯವನ್ನು ಓದಲಾಗುತ್ತಿದೆ...",
            "ocr_failed": "ಈ ಸ್ಕ್ರೀನ್‌ಶಾಟ್‌ನಿಂದ ಪಠ್ಯವನ್ನು ಓದಲಾಗಲಿಲ್ಲ. ದಯವಿಟ್ಟು ಕೆಳಗೆ ಸಂದೇಶವನ್ನು ಟೈಪ್ ಅಥವಾ ಪೇಸ್ಟ್ ಮಾಡಿ.",
            "ocr_unavailable": "ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಓದುವ (OCR) ಸೇವೆ ಈಗ ಲಭ್ಯವಿಲ್ಲ. ನೀವು ಕೆಳಗೆ ಸಂದೇಶವನ್ನು ಪೇಸ್ಟ್ ಮಾಡಬಹುದು.",
            "check_btn": "🔍 ಸಂದೇಶ ಪರಿಶೀಲಿಸಿ",
            "empty_warning": "ದಯವಿಟ್ಟು ಮೊದಲು ಒಂದು ಸಂದೇಶವನ್ನು ಪೇಸ್ಟ್ ಮಾಡಿ.",
            "score_label": "ಅಪಾಯದ ಅಂಕ",
            "reasons_header": "ಇದನ್ನು ಏಕೆ ಗುರುತಿಸಲಾಗಿದೆ:",
            "no_reasons": "ಯಾವುದೇ ಸಾಮಾನ್ಯ ವಂಚನೆ ಲಕ್ಷಣಗಳು ಕಂಡುಬಂದಿಲ್ಲ. ಆದರೂ ಅಪರಿಚಿತರು ಹಣ ಅಥವಾ ಒಟಿಪಿ ಕೇಳಿದರೆ ಎಚ್ಚರದಿಂದಿರಿ.",
            "urls_header": "ಈ ಸಂದೇಶದಲ್ಲಿ ಕಂಡುಬಂದ ಲಿಂಕ್‌ಗಳು:",
            "vt_flagged": "VirusTotal: {total} ಭದ್ರತಾ ಎಂಜಿನ್‌ಗಳಲ್ಲಿ {flagged} ಎಂಜಿನ್‌ಗಳು ಈ ಲಿಂಕ್ ಅಪಾಯಕಾರಿ ಎಂದು ಗುರುತಿಸಿವೆ.",
            "vt_clean": "VirusTotal: {total} ಭದ್ರತಾ ಎಂಜಿನ್‌ಗಳಲ್ಲಿ 0 ಎಂಜಿನ್‌ಗಳು ಇದನ್ನು ಅಪಾಯಕಾರಿ ಎಂದು ಗುರುತಿಸಿವೆ.",
            "vt_unavailable": "VirusTotal: ಪರಿಶೀಲಿಸಲಾಗಲಿಲ್ಲ (ಆಫ್‌ಲೈನ್ ಅಥವಾ ಇನ್ನೂ ಸ್ಕ್ಯಾನ್ ಆಗಿಲ್ಲ).",
        },
        "verdicts": {
            "Likely Scam": "ಬಹುಶಃ ವಂಚನೆ — ಲಿಂಕ್ ಒತ್ತಬೇಡಿ, ಒಟಿಪಿ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ, ಹಣ ಪಾವತಿಸಬೇಡಿ!",
            "Suspicious": "ಅನುಮಾನಾಸ್ಪದ — ಯಾವುದೇ ಕ್ರಮ ಕೈಗೊಳ್ಳುವ ಮೊದಲು ಅಧಿಕೃತ ಬ್ಯಾಂಕ್ ಅಥವಾ ಕಂಪನಿಯನ್ನು ಸಂಪರ್ಕಿಸಿ.",
            "Looks Safe": "ಸುರಕ್ಷಿತವಾಗಿ ಕಾಣುತ್ತಿದೆ — ಸ್ಪಷ್ಟ ವಂಚನೆ ಲಕ್ಷಣಗಳು ಕಂಡುಬಂದಿಲ್ಲ.",
        },
        "reasons": {
            "rule_kyc_update": "ಕೆವೈಸಿ, ಪ್ಯಾನ್ ಅಥವಾ ಆಧಾರ್ ಅಪ್ಡೇಟ್ ಬಗ್ಗೆ ಕೇಳುತ್ತದೆ — ಬ್ಯಾಂಕ್‌ಗಳು SMS ಲಿಂಕ್ ಮೂಲಕ ಕೆವೈಸಿ ಕೇಳುವುದಿಲ್ಲ.",
            "rule_otp_pin": "ಒಟಿಪಿ, ಪಿನ್, ಸಿವಿವಿ ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಕೇಳುತ್ತದೆ — ಇವುಗಳನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.",
            "rule_account_block": "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ, ಯುಪಿಐ ಅಥವಾ ಸಿಮ್ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ ಎಂದು ಭಯಪಡಿಸುತ್ತದೆ.",
            "rule_urgency": "ತಪ್ಪು ನಿರ್ಧಾರ ತೆಗೆದುಕೊಳ್ಳುವಂತೆ ಮಾಡಲು ಅತಿಯಾದ ತುರ್ತು ತೋರಿಸುತ್ತದೆ.",
            "rule_lottery_prize": "ನೀವು ಭಾಗವಹಿಸದ ಲಾಟರಿ, ಬಹುಮಾನ ಅಥವಾ ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್ ಆಮಿಷ ತೋರಿಸುತ್ತದೆ.",
            "rule_electricity_disconnect": "ವಿದ್ಯುತ್ ಅಥವಾ ಬೆಸ್ಕಾಂ ಸಂಪರ್ಕ ಕಡಿತಗೊಳಿಸುವುದಾಗಿ ಬೆದರಿಸುತ್ತದೆ — ಇದು ಸಾಮಾನ್ಯ ವಂಚನೆ.",
            "rule_fake_job": "ಸುಲಭ ಪಾರ್ಟ್-ಟೈಮ್ ಅಥವಾ ಮನೆಯಿಂದಲೇ ಕೆಲಸಕ್ಕೆ ದೊಡ್ಡ ಸಂಬಳದ ಆಮಿಷ ತೋರಿಸುತ್ತದೆ.",
            "rule_parcel_customs": "ಪಾರ್ಸೆಲ್ ಅಥವಾ ಕೊರಿಯರ್ ಕಸ್ಟಮ್ಸ್‌ನಲ್ಲಿ ಸಿಲುಕಿದೆ ಎಂದು ಶುಲ್ಕ ಕೇಳುತ್ತದೆ.",
            "rule_digital_arrest": "ಪೊಲೀಸ್, ಸಿಬಿಐ ಅಥವಾ ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ಬೆದರಿಕೆ ಹಾಕುತ್ತದೆ — ಭಾರತೀಯ ಪೊಲೀಸರು ವೀಡಿಯೊ ಕರೆಯಲ್ಲಿ ಬಂಧಿಸುವುದಿಲ್ಲ.",
            "rule_remote_apk": "ಎನಿಡೆಸ್ಕ್, ಟೀಮ್‌ವ್ಯೂವರ್ ಅಥವಾ ಎಪಿಕೆ ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಲು ಕೇಳುತ್ತದೆ — ಇದು ನಿಮ್ಮ ಫೋನ್ ನಿಯಂತ್ರಣವನ್ನು ವಂಚಕರಿಗೆ ನೀಡುತ್ತದೆ.",
            "rule_call_impersonation": "ಕರೆ ಮಾಡಿದವರು ಬ್ಯಾಂಕ್, ಪೊಲೀಸ್ ಅಥವಾ ಕೊರಿಯರ್ ಅಧಿಕಾರಿ ಎಂದು ಹೇಳಿಕೊಳ್ಳುತ್ತಿದ್ದಾರೆ — ನೀವೇ ಅಧಿಕೃತ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಿ ದೃಢೀಕರಿಸಿ.",
            "rule_call_family_emergency": "ನಿಮ್ಮ ಕುಟುಂಬದವರಿಗೆ ಅಪಘಾತ ಅಥವಾ ತೊಂದರೆಯಾಗಿದೆ ಎಂದು ತುರ್ತು ಹಣ ಕೇಳುತ್ತಿದ್ದಾರೆ — ಮೊದಲು ನಿಮ್ಮ ಕುಟುಂಬದವರಿಗೆ ನೇರವಾಗಿ ಕರೆ ಮಾಡಿ.",
            "rule_call_qr_receive": "ಹಣ ಪಡೆಯಲು QR ಕೋಡ್ ಸ್ಕ್ಯಾನ್ ಮಾಡಿ ಅಥವಾ UPI ಪಿನ್ ಹಾಕಿ ಎಂದು ಹೇಳುತ್ತಿದ್ದಾರೆ — ಹಣ ಪಡೆಯಲು ಪಿನ್ ಅಥವಾ QR ಸ್ಕ್ಯಾನ್ ಬೇಕಾಗಿಲ್ಲ.",
            "url_plain_http": "ಸುರಕ್ಷಿತ https ಬದಲಿಗೆ ಅಸುರಕ್ಷಿತ http ಲಿಂಕ್ ಬಳಸುತ್ತಿದೆ.",
            "url_shortener": "ನಿಜವಾದ ವೆಬ್‌ಸೈಟ್ ಮರೆಮಾಡುವ ಶಾರ್ಟ್ ಲಿಂಕ್ ಬಳಸುತ್ತಿದೆ.",
            "url_risky_tld": "ವಂಚನೆಯಲ್ಲಿ ಸಾಮಾನ್ಯವಾಗಿ ಬಳಸುವ ಅಪಾಯಕಾರಿ ಡೊಮೇನ್ ಬಳಸುತ್ತಿದೆ.",
            "url_raw_ip": "ಸರಿಯಾದ ವೆಬ್‌ಸೈಟ್ ಹೆಸರಿನ ಬದಲಿಗೆ ನೇರ IP ವಿಳಾಸವನ್ನು ಬಳಸುತ್ತಿದೆ.",
            "url_brand_impersonation": "ನಕಲಿ ವೆಬ್‌ಸೈಟ್‌ನಲ್ಲಿ ಪ್ರಸಿದ್ಧ ಬ್ಯಾಂಕ್ ಅಥವಾ ಸಂಸ್ಥೆಯ ಹೆಸರನ್ನು ನಕಲು ಮಾಡುತ್ತಿದೆ.",
            "upi_missing_pa": "QR ಕೋಡ್‌ನಲ್ಲಿ ಮಾನ್ಯವಾದ UPI ಐಡಿ ಇಲ್ಲ.",
            "upi_missing_name": "QR ಕೋಡ್‌ನಲ್ಲಿ ಪಾವತಿಸುವವರ ಹೆಸರು ಇಲ್ಲ — ಪಿನ್ ಹಾಕುವ ಮೊದಲು ಪರಿಶೀಲಿಸಿ.",
            "upi_fixed_amount": "ಈ QR ಕೋಡ್‌ನಲ್ಲಿ ನಿಗದಿತ ಮೊತ್ತವನ್ನು ಮೊದಲೇ ಸೇರಿಸಲಾಗಿದೆ. ಪಾವತಿಸುವ ಮೊದಲು ಮೊತ್ತವನ್ನು ದೃಢೀಕರಿಸಿ.",
            "upi_personal_id_for_business": "ಇದು ವ್ಯಾಪಾರದ QR ಬದಲಿಗೆ ವೈಯಕ್ತಿಕ UPI ಐಡಿಯಂತೆ ಕಾಣುತ್ತಿದೆ. ಅಂಗಡಿಯವರೊಂದಿಗೆ ದೃಢೀಕರಿಸಿ.",
        },
        "qr_tab": {
            "header": "ಪಾವತಿಸುವ ಮೊದಲು UPI QR ಕೋಡ್ ಪರಿಶೀಲಿಸಿ",
            "instructions": (
                "ಹಣ ಪಾವತಿಸುವ ಮೊದಲು QR ಕೋಡ್ ಫೋಟೋ ಅಥವಾ ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ. "
                "ನೀವು ಅಂಗಡಿಗೆ ಪಾವತಿಸುತ್ತಿದ್ದರೆ, ಕೆಳಗಿನ ಬಾಕ್ಸ್ ಅನ್ನು ಟಿಕ್ ಮಾಡಿ."
            ),
            "upload_label": "QR ಕೋಡ್ ಫೋಟೋ ಅಥವಾ ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ",
            "business_checkbox": "ನಾನು ಅಂಗಡಿ/ವ್ಯಾಪಾರಕ್ಕೆ ಪಾವತಿಸುತ್ತಿದ್ದೇನೆ",
            "decode_error": "ಈ ಚಿತ್ರದಿಂದ QR ಕೋಡ್ ಓದಲಾಗಲಿಲ್ಲ. ಉತ್ತಮ ಬೆಳಕಿನಲ್ಲಿ ಸ್ಪಷ್ಟವಾದ ಫೋಟೋ ತೆಗೆದು ಪ್ರಯತ್ನಿಸಿ.",
            "upi_detected": "UPI ಪಾವತಿ QR ಕೋಡ್ ಪತ್ತೆಯಾಗಿದೆ",
            "non_upi_detected": "ಇದು UPI ಪಾವತಿ QR ಕೋಡ್ ಅಲ್ಲ (ಇದರಲ್ಲಿ ಪಠ್ಯ ಅಥವಾ ವೆಬ್‌ಸೈಟ್ ಲಿಂಕ್ ಇದೆ).",
            "pa_label": "UPI ಐಡಿ (pa)",
            "pn_label": "ಪಡೆಯುವವರ ಹೆಸರು (pn)",
            "am_label": "ನಿಗದಿತ ಮೊತ್ತ (am)",
            "tn_label": "ಟಿಪ್ಪಣಿ (tn)",
            "not_provided": "(ನೀಡಲಾಗಿಲ್ಲ)",
            "warnings_header": "ಸುರಕ್ಷತಾ ಎಚ್ಚರಿಕೆಗಳು:",
            "no_warnings": "ಯಾವುದೇ QR ಎಚ್ಚರಿಕೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ. ನಿಮ್ಮ UPI ಆ್ಯಪ್‌ನಲ್ಲಿ ತೋರಿಸುವ ಹೆಸರನ್ನು ಯಾವಾಗಲೂ ದೃಢೀಕರಿಸಿ.",
            "raw_label": "QR ಕೋಡ್‌ನ ಮೂಲ ಮಾಹಿತಿ:",
            "spoken_upi_template": "ಈ QR ಕೋಡ್ {pn} ಅವರಿಗೆ, UPI ಐಡಿ {pa}{amount_part} ಪಾವತಿಸುತ್ತದೆ.",
            "spoken_amount_part": ", ಮೊತ್ತ {am} ರೂಪಾಯಿಗಳು",
            "spoken_unknown_name": "ಅಪರಿಚಿತ ವ್ಯಕ್ತಿ",
            "spoken_non_upi_link": "ಈ QR ಕೋಡ್ UPI ಪಾವತಿ ಅಲ್ಲ. ಇದು ವೆಬ್‌ಸೈಟ್ ಲಿಂಕ್ ತೆರೆಯುತ್ತದೆ.",
            "spoken_non_upi_text": "ಈ QR ಕೋಡ್ UPI ಪಾವತಿ ಅಲ್ಲ. ಇದರಲ್ಲಿ ಸಾಮಾನ್ಯ ಪಠ್ಯ ಇದೆ.",
        },
        "help_tab": {
            "header": "ನನಗೆ ಮೋಸವಾಗಿದೆ — ತಕ್ಷಣ ಏನು ಮಾಡಬೇಕು",
            "instructions": (
                "ನೀವು ವಂಚನೆಗೆ ಒಳಗಾಗಿದ್ದರೆ ಮೊದಲ ಎರಡು ಗಂಟೆಗಳಲ್ಲಿ ಕ್ರಮ ಕೈಗೊಳ್ಳಿ. "
                "ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ, cybercrime.gov.in ನಲ್ಲಿ ದೂರು ನೀಡಿ ಮತ್ತು ಬ್ಯಾಂಕ್ ಕಾರ್ಡ್ ಬ್ಲಾಕ್ ಮಾಡಿಸಿ."
            ),
            "steps_header": "ಈ ಹಂತಗಳನ್ನು ತಕ್ಷಣ ಅನುಸರಿಸಿ (ಮೊದಲ 2 ಗಂಟೆಗಳು ಬಹಳ ಮುಖ್ಯ):",
            "steps": [
                "1. ತಕ್ಷಣ **1930** (ರಾಷ್ಟ್ರೀಯ ಸೈಬರ್ ಕ್ರೈಮ್ ಸಹಾಯವಾಣಿ) ಗೆ ಕರೆ ಮಾಡಿ — ಬೇಗ ದೂರು ನೀಡಿದರೆ ವಂಚಕರ ಬ್ಯಾಂಕ್ ಖಾತೆಯನ್ನು ಫ್ರೀಜ್ ಮಾಡಬಹುದು.",
                "2. **https://cybercrime.gov.in** ವೆಬ್‌ಸೈಟ್‌ನಲ್ಲಿ ಆನ್‌ಲೈನ್ ದೂರು ದಾಖಲಿಸಿ.",
                "3. ನಿಮ್ಮ ಕಾರ್ಡ್ ಮತ್ತು UPI ಬ್ಲಾಕ್ ಮಾಡಲು ಬ್ಯಾಂಕಿನ ಅಧಿಕೃತ ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ.",
                "4. ಸುರಕ್ಷಿತ ಸಾಧನದಿಂದ ನಿಮ್ಮ ಬ್ಯಾಂಕಿಂಗ್, UPI ಮತ್ತು ಇಮೇಲ್ ಪಾಸ್‌ವರ್ಡ್‌ಗಳನ್ನು ಬದಲಾಯಿಸಿ.",
                "5. ವಂಚಕರು ಡೌನ್‌ಲೋಡ್ ಮಾಡಲು ಹೇಳಿದ ಯಾವುದೇ ಆ್ಯಪ್ (AnyDesk, TeamViewer, .apk ಫೈಲ್) ಅನ್ನು ತಕ್ಷಣ ಅನ್‌ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಿ.",
                "6. ಎಲ್ಲಾ ಪುರಾವೆಗಳನ್ನು ಉಳಿಸಿ: ಸಂದೇಶಗಳ ಸ್ಕ್ರೀನ್‌ಶಾಟ್, ಫೋನ್ ಸಂಖ್ಯೆಗಳು, UPI ID ಮತ್ತು UTR ಸಂಖ್ಯೆ.",
            ],
            "form_header": "ದೂರು ಸಾರಾಂಶವನ್ನು ತಯಾರಿಸಿ (1930 / cybercrime.gov.in ಗಾಗಿ)",
            "name_label": "ನಿಮ್ಮ ಹೆಸರು",
            "datetime_label": "ಘಟನೆಯ ದಿನಾಂಕ ಮತ್ತು ಸಮಯ",
            "amount_label": "ಕಳೆದುಕೊಂಡ ಮೊತ್ತ (₹)",
            "utr_label": "ವಹಿವಾಟು ಸಂಖ್ಯೆ / UTR ಸಂಖ್ಯೆ",
            "desc_label": "ಏನಾಯಿತು? (ಸಂಕ್ಷಿಪ್ತ ವಿವರಣೆ)",
            "generate_btn": "📝 ಸಾರಾಂಶ ತಯಾರಿಸಿ",
            "summary_header": "ಕಾಪಿ ಮಾಡಬಹುದಾದ ದೂರು ಸಾರಾಂಶ:",
            "summary_template": (
                "ಸೈಬರ್ ವಂಚನೆ ದೂರು ಸಾರಾಂಶ (CYBERCRIME SUMMARY)\n"
                "------------------------------------------\n"
                "ದೂರುದಾರರ ಹೆಸರು: {name}\n"
                "ದಿನಾಂಕ ಮತ್ತು ಸಮಯ: {datetime}\n"
                "ಕಳೆದುಕೊಂಡ ಮೊತ್ತ: Rs. {amount}\n"
                "ವಹಿವಾಟು / UTR ಸಂಖ್ಯೆ: {utr}\n"
                "ವಿವರಗಳು: {desc}\n\n"
                "1930 / cybercrime.gov.in ಮೂಲಕ ವರದಿ ಮಾಡಲಾಗಿದೆ"
            ),
        },
    },
}


def get_text(lang: str) -> dict:
    """Return translation dictionary for 'en' or 'kn' (defaults to 'en')."""
    return TRANSLATIONS.get(lang, TRANSLATIONS["en"])
